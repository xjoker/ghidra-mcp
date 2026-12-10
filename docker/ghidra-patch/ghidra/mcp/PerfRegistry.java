/* ###
 * IP: GHIDRA-MCP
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
package ghidra.mcp;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.LongAdder;

/**
 * Lock-free JVM performance registry for ghidra-mcp decompiler observability.
 *
 * <p>Fast path (&lt; 250ms) performs zero heap allocations, updating only {@link LongAdder}
 * counters and fixed-bucket latency histograms. Only calls taking &gt;= 250ms touch the
 * bounded synchronized Top-200 slowest functions table.
 */
public final class PerfRegistry {

	public static final String[] BUCKET_LABELS =
		{ "<10ms", "<50ms", "<250ms", "<1s", "<5s", "<30s", ">=30s" };

	private static final int BUCKET_COUNT = 7;
	private static final int MAX_SLOW_ENTRIES = 200;
	public static final long SLOW_THRESHOLD_MS = 250L;

	private static volatile boolean enabled =
		Boolean.parseBoolean(System.getProperty("ghidra.mcp.observability.enabled", "true"));

	private static final LongAdder decompileCalls = new LongAdder();
	private static final LongAdder decompileFailures = new LongAdder();
	private static final LongAdder decompileTotalNanos = new LongAdder();
	private static final LongAdder[] histogram = new LongAdder[BUCKET_COUNT];

	static {
		for (int i = 0; i < BUCKET_COUNT; i++) {
			histogram[i] = new LongAdder();
		}
	}

	private static final Object SLOW_LOCK = new Object();
	private static final HashMap<String, Long> slowestFunctions = new HashMap<>(256);
	private static volatile long minSlowMs = 0L;

	private PerfRegistry() {
		// Utility class
	}

	public static boolean isEnabled() {
		return enabled;
	}

	public static void setEnabled(boolean value) {
		enabled = value;
	}

	public static boolean shouldRecordSlow(long elapsedMs) {
		return elapsedMs >= SLOW_THRESHOLD_MS && elapsedMs > minSlowMs;
	}

	/**
	 * Record a single decompile invocation.
	 *
	 * @param address function address or item identifier
	 * @param elapsedNanos elapsed time in nanoseconds
	 * @param failed true if the invocation failed
	 */
	public static void recordDecompile(String address, long elapsedNanos, boolean failed) {
		if (!enabled) {
			return;
		}
		decompileCalls.increment();
		if (failed) {
			decompileFailures.increment();
		}
		long nanos = elapsedNanos < 0L ? 0L : elapsedNanos;
		decompileTotalNanos.add(nanos);

		long millis = nanos / 1_000_000L;
		histogram[bucketIndex(millis)].increment();

		if (millis >= SLOW_THRESHOLD_MS && millis > minSlowMs) {
			recordSlow(address, millis);
		}
	}

	private static int bucketIndex(long millis) {
		if (millis < 10L) {
			return 0;
		}
		if (millis < 50L) {
			return 1;
		}
		if (millis < 250L) {
			return 2;
		}
		if (millis < 1_000L) {
			return 3;
		}
		if (millis < 5_000L) {
			return 4;
		}
		if (millis < 30_000L) {
			return 5;
		}
		return 6;
	}

	private static void recordSlow(String address, long millis) {
		if (millis <= minSlowMs) {
			return;
		}
		String key = (address == null || address.isEmpty()) ? "<unknown>" : address;
		synchronized (SLOW_LOCK) {
			if (millis <= minSlowMs) {
				return;
			}
			Long existing = slowestFunctions.get(key);
			if (existing != null) {
				if (millis > existing.longValue()) {
					slowestFunctions.put(key, millis);
					if (slowestFunctions.size() >= MAX_SLOW_ENTRIES
						&& existing.longValue() <= minSlowMs) {
						recomputeMinSlowMsLocked();
					}
				}
				return;
			}
			if (slowestFunctions.size() < MAX_SLOW_ENTRIES) {
				slowestFunctions.put(key, millis);
				if (slowestFunctions.size() >= MAX_SLOW_ENTRIES) {
					recomputeMinSlowMsLocked();
				}
				return;
			}
			String minKey = null;
			long minVal = Long.MAX_VALUE;
			for (Map.Entry<String, Long> entry : slowestFunctions.entrySet()) {
				long val = entry.getValue().longValue();
				if (val < minVal) {
					minVal = val;
					minKey = entry.getKey();
				}
			}
			if (minKey != null && millis > minVal) {
				slowestFunctions.remove(minKey);
				slowestFunctions.put(key, millis);
				recomputeMinSlowMsLocked();
			}
			else if (minVal != Long.MAX_VALUE) {
				minSlowMs = minVal;
			}
		}
	}

	private static void recomputeMinSlowMsLocked() {
		if (slowestFunctions.size() < MAX_SLOW_ENTRIES) {
			minSlowMs = 0L;
			return;
		}
		long minVal = Long.MAX_VALUE;
		for (Long val : slowestFunctions.values()) {
			long v = val.longValue();
			if (v < minVal) {
				minVal = v;
			}
		}
		minSlowMs = (minVal == Long.MAX_VALUE) ? 0L : minVal;
	}

	/**
	 * Snapshot counter and histogram values.
	 *
	 * @return {@code long[10]} containing:
	 *         {@code [calls, failures, totalNanos, <10ms, <50ms, <250ms, <1s, <5s, <30s, >=30s]}
	 */
	public static long[] snapshotCounts() {
		long[] out = new long[3 + BUCKET_COUNT];
		out[0] = decompileCalls.sum();
		out[1] = decompileFailures.sum();
		out[2] = decompileTotalNanos.sum();
		for (int i = 0; i < BUCKET_COUNT; i++) {
			out[3 + i] = histogram[i].sum();
		}
		return out;
	}

	/**
	 * Return a compact JSON array of the top slowest functions sorted descending by duration.
	 *
	 * @return JSON string, e.g. {@code [{"address":"0x1000","ms":1234}]}
	 */
	public static String slowestFunctionsJson() {
		return slowestFunctionsJson(MAX_SLOW_ENTRIES);
	}

	/**
	 * Return a compact JSON array of up to {@code limit} slowest functions sorted descending.
	 *
	 * @param limit maximum number of entries to include (clamped to [0, 200])
	 * @return compact JSON array string
	 */
	public static String slowestFunctionsJson(int limit) {
		if (limit <= 0) {
			return "[]";
		}
		List<Map.Entry<String, Long>> entries;
		synchronized (SLOW_LOCK) {
			if (slowestFunctions.isEmpty()) {
				return "[]";
			}
			entries = new ArrayList<>(slowestFunctions.entrySet());
		}
		entries.sort(Comparator.<Map.Entry<String, Long>> comparingLong(e -> e.getValue().longValue())
				.reversed()
				.thenComparing(Map.Entry::getKey));

		int count = Math.min(limit, entries.size());
		StringBuilder sb = new StringBuilder(count * 32 + 2);
		sb.append('[');
		for (int i = 0; i < count; i++) {
			if (i > 0) {
				sb.append(',');
			}
			Map.Entry<String, Long> e = entries.get(i);
			sb.append("{\"address\":\"");
			appendJsonEscaped(sb, e.getKey());
			sb.append("\",\"ms\":");
			sb.append(e.getValue().longValue());
			sb.append('}');
		}
		sb.append(']');
		return sb.toString();
	}

	private static void appendJsonEscaped(StringBuilder sb, String s) {
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '"':
					sb.append("\\\"");
					break;
				case '\\':
					sb.append("\\\\");
					break;
				case '\b':
					sb.append("\\b");
					break;
				case '\f':
					sb.append("\\f");
					break;
				case '\n':
					sb.append("\\n");
					break;
				case '\r':
					sb.append("\\r");
					break;
				case '\t':
					sb.append("\\t");
					break;
				default:
					if (c < 0x20) {
						sb.append(String.format("\\u%04x", (int) c));
					}
					else {
						sb.append(c);
					}
					break;
			}
		}
	}

	/**
	 * Reset all counters, histogram buckets, and slowest function entries.
	 */
	public static void reset() {
		decompileCalls.reset();
		decompileFailures.reset();
		decompileTotalNanos.reset();
		for (int i = 0; i < BUCKET_COUNT; i++) {
			histogram[i].reset();
		}
		synchronized (SLOW_LOCK) {
			slowestFunctions.clear();
			minSlowMs = 0L;
		}
	}
}
