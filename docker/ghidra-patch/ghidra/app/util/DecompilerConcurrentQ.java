/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util;

import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import generic.concurrent.*;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.mcp.PerfRegistry;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import utility.function.Dummy;

/**
 * A class to perform some of the boilerplate setup of the {@link ConcurrentQ} that is shared
 * amongst clients that perform decompilation in parallel.
 *
 * <p>This class can be used in a blocking or non-blocking fashion.
 *
 * <ul>
 * 		<li>For blocking usage, call
 * 		one of the <u>{@code add}</u> methods to put items in the queue and then call
 * 		{@link #waitForResults()}.</li>
 * 		<li>For non-blocking usage, simply call
 * 		{@link #process(Iterator, Consumer)}, passing the consumer of the results.</li>
 * </ul>
 *
 * @param <I> The input data needed by the supplied {@link QCallback}
 * @param <R> The result data (can be the same as {@code I} if there is no result) returned
 *            by the {@link QCallback#process(Object, TaskMonitor)} method.
 */
public class DecompilerConcurrentQ<I, R> {

	private static final boolean ISOLATE_ENABLED =
		!Boolean.getBoolean("ghidra.mcp.patch.decompiler_q.disable");
	private static final long MAX_LOGGED_FAILURES = 20L;
	private static final long CIRCUIT_BREAKER_MIN_FAILURES = 1000L;

	private ConcurrentQ<I, R> queue;
	private Consumer<R> resultConsumer = Dummy.consumer();
	private final AtomicLong totalProcessed = new AtomicLong();
	private final AtomicLong failureCount = new AtomicLong();
	private final AtomicLong listenerFailureCount = new AtomicLong();

	public DecompilerConcurrentQ(QCallback<I, R> callback, TaskMonitor monitor) {
		this(callback, AutoAnalysisManager.getSharedAnalsysThreadPool(), true, monitor);
	}

	public DecompilerConcurrentQ(QCallback<I, R> callback, String threadPoolName,
			TaskMonitor monitor) {
		this(callback, GThreadPool.getSharedThreadPool(threadPoolName), true, monitor);
	}

	public DecompilerConcurrentQ(QCallback<I, R> callback, GThreadPool pool, boolean collectResults,
			TaskMonitor monitor) {
		// @formatter:off
		queue = new ConcurrentQBuilder<I, R>()
			.setCollectResults(collectResults)
			.setThreadPool(pool)
			.setMonitor(monitor)
			.setListener(new InternalResultListener())
			.build(wrapCallback(callback));
		// @formatter:on
	}

	private QCallback<I, R> wrapCallback(QCallback<I, R> delegate) {
		Objects.requireNonNull(delegate, "callback must not be null");
		return (item, monitor) -> {
			boolean observe = PerfRegistry.isEnabled();
			long startNanos = observe ? System.nanoTime() : 0L;
			boolean failed = false;
			try {
				R result = delegate.process(item, monitor);
				totalProcessed.incrementAndGet();
				return result;
			}
			catch (Throwable t) {
				failed = true;
				long total = totalProcessed.incrementAndGet();
				if (!ISOLATE_ENABLED || isFatalOrCancelled(t) ||
					(monitor != null && monitor.isCancelled())) {
					rethrow(t);
				}
				long failures = failureCount.incrementAndGet();
				if (failures <= MAX_LOGGED_FAILURES) {
					Msg.warn(DecompilerConcurrentQ.this,
						"Isolated decompiler failure #" + failures + " for item " + item + ": " + t,
						t);
				}
				if (failures > CIRCUIT_BREAKER_MIN_FAILURES && failures * 100 > total) {
					Msg.error(DecompilerConcurrentQ.this,
						"DecompilerConcurrentQ circuit breaker tripped (" + failures +
							" failures out of " + total + " items)",
						t);
					rethrow(t);
				}
				return null;
			}
			finally {
				if (observe) {
					long elapsedNanos = System.nanoTime() - startNanos;
					long elapsedMs = elapsedNanos / 1_000_000L;
					String itemLabel = (elapsedMs >= PerfRegistry.SLOW_THRESHOLD_MS
						&& PerfRegistry.shouldRecordSlow(elapsedMs))
							? String.valueOf(item)
							: null;
					PerfRegistry.recordDecompile(itemLabel, elapsedNanos, failed);
				}
			}
		};
	}

	private static boolean isFatalOrCancelled(Throwable t) {
		Throwable cur = t;
		int depth = 0;
		while (cur != null && depth++ < 8) {
			if (cur instanceof VirtualMachineError || cur instanceof Error
				|| cur instanceof InterruptedException || cur instanceof CancelledException) {
				return true;
			}
			cur = cur.getCause();
		}
		return false;
	}

	private static void rethrow(Throwable t) throws Exception {
		if (t instanceof Error) {
			throw (Error) t;
		}
		if (t instanceof Exception) {
			throw (Exception) t;
		}
		throw new RuntimeException(t);
	}

	public void addAll(Collection<I> collection) {
		queue.add(collection);
	}

	public void addAll(Iterator<I> iterator) {
		queue.add(iterator);
	}

	public void add(I i) {
		queue.add(i);
	}

	/**
	 * Adds all items to the queue for processing.  The results will be passed to the given consumer
	 * as they are produced.
	 *
	 * @param functions the functions to process
	 * @param consumer the results consumer
	 */
	public void process(Iterator<I> functions, Consumer<R> consumer) {
		this.resultConsumer = Objects.requireNonNull(consumer);
		addAll(functions);
	}

	/**
	 * Waits for all results to be delivered.  The client is responsible for processing the
	 * results and handling any exceptions that may have occurred.
	 *
	 * @return all results
	 * @throws InterruptedException if interrupted while waiting
	 */
	public Collection<QResult<I, R>> waitForResults() throws InterruptedException {
		try {
			return queue.waitForResults();
		}
		finally {
			queue.dispose();
		}
	}

	/**
	 * Waits for all work to finish. Any exception encountered will trigger all processing to
	 * stop.  If you wish for the work to continue despite exceptions, then use
	 * {@link #waitForResults()}.
	 *
	 * @throws InterruptedException if interrupted while waiting
	 * @throws Exception any exception that is encountered while processing items.
	 */
	public void waitUntilDone() throws InterruptedException, Exception {
		try {
			queue.waitUntilDone();
		}
		finally {
			queue.dispose();
		}
	}

	public void dispose() {
		queue.dispose();
	}

	/**
	 * Calls dispose on the queue being processed.  Further, the call will block for up to
	 * {@code timeoutSeconds} while waiting for the queue to finish processing.
	 *
	 * @param timeoutSeconds the number of seconds to wait for the disposed queue to finish
	 *        processing
	 */
	public void dispose(long timeoutSeconds) {
		queue.dispose();

		boolean finished = false;
		try {
			finished = queue.waitUntilDone(timeoutSeconds, TimeUnit.SECONDS);
		}
		catch (InterruptedException e) {
			// we tried!
		}

		if (!finished) {
			Msg.debug(this,
				"Unable to shutdown all tasks in " + timeoutSeconds + " " + TimeUnit.SECONDS);
		}
	}

	private class InternalResultListener implements QItemListener<I, R> {
		@Override
		public void itemProcessed(QResult<I, R> result) {
			try {
				R r = result.getResult();
				if (r != null) {
					resultConsumer.accept(r);
				}
			}
			catch (Throwable t) {
				if (!ISOLATE_ENABLED || isFatalOrCancelled(t)) {
					// This code is an asynchronous callback.  Handle the exception the same way as
					// the waitXyz() method do, which is to shutdown the queue.
					Msg.error(this, "Unexpected exception getting Decompiler result", t);
					queue.dispose();
					if (t instanceof Error) {
						throw (Error) t;
					}
					if (t instanceof InterruptedException) {
						Thread.currentThread().interrupt();
					}
					return;
				}
				long failures = listenerFailureCount.incrementAndGet();
				if (failures <= MAX_LOGGED_FAILURES) {
					Msg.warn(this,
						"Isolated exception handling Decompiler result #" + failures + ": " + t, t);
				}
			}
		}
	}
}
