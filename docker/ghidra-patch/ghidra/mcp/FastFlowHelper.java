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
package ghidra.mcp;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.task.TaskMonitor;

/**
 * Pure-JVM fast flow helpers for large Mach-O/ELF/PE binaries.
 * <p>
 * Runs inside the JVM without JPype per-symbol/per-instruction overhead, supporting
 * multi-threaded ARM64 tail-call pre-filtering and bounded 1-hop bottom-up {@code NoReturn}
 * propagation.
 */
public final class FastFlowHelper {

	private static final int MAX_NORETURN_WRAPPER_BYTES = 128;
	private static final int MAX_PROPAGATION_CALLERS = 50_000;
	private static final int MIN_TAILCALL_SLICE_BYTES = 256 * 1024;
	private static final int MAX_TAILCALL_SLICE_BYTES = 8 * 1024 * 1024;

	private static final Set<String> EXACT_NORETURN_NAMES = Set.of(
		"_abort",
		"_exit",
		"___assert_rtn",
		"___stack_chk_fail",
		"_objc_exception_throw",
		"__Unwind_Resume",
		"_pthread_exit",
		"abort",
		"exit",
		"__stack_chk_fail",
		"objc_exception_throw",
		"_swift_stdlib_reportFatalError",
		"_swift_unexpectedError",
		"_swift_deletedMethodError",
		"_swift_errorInMain",
		"_swift_abortRetainUnowned",
		"_swift_dynamicCastFailure",
		"swift_stdlib_reportFatalError",
		"swift_unexpectedError",
		"swift_deletedMethodError",
		"swift_errorInMain",
		"swift_abortRetainUnowned",
		"swift_dynamicCastFailure"
	);

	private FastFlowHelper() {
	}

	private static final class TailCallCandidate {
		final long insnOffset;
		final long targetOffset;

		TailCallCandidate(long insnOffset, long targetOffset) {
			this.insnOffset = insnOffset;
			this.targetOffset = targetOffset;
		}
	}

	private static final class TailCallSliceResult {
		final List<TailCallCandidate> candidates;
		final int scanned;

		TailCallSliceResult(List<TailCallCandidate> candidates, int scanned) {
			this.candidates = candidates;
			this.scanned = scanned;
		}
	}

	private static final class BlockSlice {
		final MemoryBlock block;
		final long startOffset;
		final int length;

		BlockSlice(MemoryBlock block, long startOffset, int length) {
			this.block = block;
			this.startOffset = startOffset;
			this.length = length;
		}
	}

	private static boolean isKnownNoReturnSymbol(String name) {
		if (name == null || name.isEmpty()) {
			return false;
		}
		if ("_swift_willThrow".equals(name) || "swift_willThrow".equals(name)) {
			return false;
		}
		if (EXACT_NORETURN_NAMES.contains(name)) {
			return true;
		}
		if ((name.startsWith("$s") || name.startsWith("_$s") ||
			name.startsWith("$S") || name.startsWith("_$S")) &&
			name.contains("s5NeverO")) {
			return true;
		}
		return false;
	}

	private static boolean isStubBlock(MemoryBlock block) {
		if (block == null) {
			return false;
		}
		String blockName = block.getName();
		return "__stubs".equals(blockName) || "__auth_stubs".equals(blockName);
	}

	/**
	 * Scans the symbol table once, marks known C/ObjC/Swift noreturn functions and their
	 * 1-hop stub thunks in {@code __stubs}/{@code __auth_stubs}, and performs bounded 1-hop
	 * bottom-up propagation to small wrapper callers whose terminating calls all target
	 * marked {@code noreturn} functions.
	 *
	 * @param program target program (caller must hold an open transaction)
	 * @param monitor optional task monitor for cancellation
	 * @return number of functions newly marked {@code setNoReturn(true)}
	 */
	public static int premarkNoReturn(Program program, TaskMonitor monitor) {
		FunctionManager funcMgr = program.getFunctionManager();
		ReferenceManager refMgr = program.getReferenceManager();
		Listing listing = program.getListing();
		Memory memory = program.getMemory();
		Set<Address> visited = new HashSet<>();
		Set<Address> noReturnEntries = new HashSet<>();
		int marked = 0;
		int seen = 0;

		SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
		while (symbols.hasNext()) {
			if ((seen++ & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				break;
			}
			Symbol sym = symbols.next();
			if (!isKnownNoReturnSymbol(sym.getName())) {
				continue;
			}
			Address addr = sym.getAddress();
			if (addr == null || !visited.add(addr)) {
				continue;
			}
			Function func = funcMgr.getFunctionAt(addr);
			if (func != null) {
				noReturnEntries.add(func.getEntryPoint());
				if (!func.hasNoReturn()) {
					func.setNoReturn(true);
					marked++;
				}
			}
			ReferenceIterator refs = refMgr.getReferencesTo(addr);
			while (refs.hasNext()) {
				Reference ref = refs.next();
				Address fromAddr = ref.getFromAddress();
				if (fromAddr == null || !isStubBlock(memory.getBlock(fromAddr))) {
					continue;
				}
				Function stubFunc = funcMgr.getFunctionContaining(fromAddr);
				if (stubFunc != null) {
					noReturnEntries.add(stubFunc.getEntryPoint());
					if (!stubFunc.hasNoReturn()) {
						stubFunc.setNoReturn(true);
						marked++;
					}
				}
			}
		}

		// Bounded 1-hop bottom-up propagation to small non-returning wrapper callers.
		Set<Address> checkedCallers = new HashSet<>();
		int callersInspected = 0;
		for (Address nrEntry : noReturnEntries) {
			if (monitor != null && monitor.isCancelled()) {
				break;
			}
			if (callersInspected >= MAX_PROPAGATION_CALLERS) {
				break;
			}
			ReferenceIterator refs = refMgr.getReferencesTo(nrEntry);
			while (refs.hasNext()) {
				if (callersInspected >= MAX_PROPAGATION_CALLERS) {
					break;
				}
				if ((callersInspected & 0x3FF) == 0 && monitor != null && monitor.isCancelled()) {
					break;
				}
				Reference ref = refs.next();
				if (ref == null || !ref.getReferenceType().isFlow()) {
					continue;
				}
				Address fromAddr = ref.getFromAddress();
				if (fromAddr == null) {
					continue;
				}
				Function caller = funcMgr.getFunctionContaining(fromAddr);
				if (caller == null || caller.hasNoReturn() || caller.isExternal()) {
					continue;
				}
				Address callerEntry = caller.getEntryPoint();
				if (callerEntry == null || !checkedCallers.add(callerEntry)) {
					continue;
				}
				callersInspected++;
				if (isSmallNoReturnWrapper(caller, listing, funcMgr)) {
					caller.setNoReturn(true);
					marked++;
				}
			}
		}

		return marked;
	}

	private static boolean isSmallNoReturnWrapper(
		Function caller,
		Listing listing,
		FunctionManager funcMgr
	) {
		AddressSetView body = caller.getBody();
		if (body == null || body.isEmpty() || body.getNumAddresses() > MAX_NORETURN_WRAPPER_BYTES) {
			return false;
		}
		int noReturnCalls = 0;
		InstructionIterator it = listing.getInstructions(body, true);
		while (it.hasNext()) {
			Instruction insn = it.next();
			if (insn == null) {
				continue;
			}
			FlowType ft = insn.getFlowType();
			if (ft == null || ft.isComputed()) {
				return false;
			}
			// Check all jump instructions BEFORE ft.isTerminal(), because Ghidra's
			// UNCONDITIONAL_JUMP and CONDITIONAL_JUMP have isTerminal() == false.
			if (ft.isJump()) {
				Address[] flows = insn.getFlows();
				if (flows == null || flows.length == 0) {
					return false;
				}
				for (Address target : flows) {
					if (target == null) {
						return false;
					}
					if (!body.contains(target)) {
						Function targetFn = funcMgr.getFunctionAt(target);
						if (targetFn == null || !targetFn.hasNoReturn()) {
							return false;
						}
						if (ft.isUnConditional()) {
							noReturnCalls++;
						}
					}
				}
				Address fallThrough = insn.getFallThrough();
				if (fallThrough != null && !body.contains(fallThrough)) {
					return false;
				}
				continue;
			}
			if (ft.isCall()) {
				boolean targetIsNoReturn = false;
				Address[] flows = insn.getFlows();
				if (flows != null && flows.length == 1 && flows[0] != null) {
					Function targetFn = funcMgr.getFunctionAt(flows[0]);
					if (targetFn != null && targetFn.hasNoReturn()) {
						targetIsNoReturn = true;
						noReturnCalls++;
					}
				}
				if (!targetIsNoReturn) {
					if (ft.isTerminal() || insn.getFlowOverride() == FlowOverride.CALL_RETURN) {
						return false;
					}
					Address fallThrough = insn.getFallThrough();
					if (fallThrough != null && !body.contains(fallThrough)) {
						return false;
					}
				}
				continue;
			}
			if (ft.isTerminal()) {
				// Return or non-trap terminal instruction -> function can return.
				String mnem = insn.getMnemonicString();
				String low = (mnem == null) ? "" : mnem.toLowerCase(java.util.Locale.ROOT);
				if (!low.startsWith("brk") && !low.startsWith("udf")
					&& !low.startsWith("ud2") && !low.startsWith("hlt")) {
					return false;
				}
				continue;
			}
			Address fallThrough = insn.getFallThrough();
			if (fallThrough != null && !body.contains(fallThrough)) {
				return false;
			}
		}
		return noReturnCalls > 0;
	}

	/**
	 * Scans executable memory blocks and marks unconditional branch instructions targeting
	 * another known function entry outside the current function body with
	 * {@link FlowOverride#CALL_RETURN}.
	 *
	 * @param program target program (caller must hold an open transaction)
	 * @param monitor optional task monitor for cancellation
	 * @return two-element array {@code [marked, scanned]}
	 */
	public static int[] applyFastTailCalls(Program program, TaskMonitor monitor) {
		return applyFastTailCalls(program, 1, monitor);
	}

	/**
	 * Parallel-capable overload of {@link #applyFastTailCalls(Program, TaskMonitor)}.
	 * On little-endian ARM64 programs, scans executable blocks across up to 32 threads at the
	 * raw 32-bit word level for {@code B imm26} candidates targeting the sorted function entry
	 * table, then applies {@link FlowOverride#CALL_RETURN} in ascending address order.
	 *
	 * @param program target program (caller must hold an open transaction)
	 * @param threads worker thread count (clamped to {@code [1, 32]})
	 * @param monitor optional task monitor for cancellation
	 * @return two-element array {@code [marked, scanned]}
	 */
	public static int[] applyFastTailCalls(Program program, int threads, TaskMonitor monitor) {
		FunctionManager funcMgr = program.getFunctionManager();
		int initialCapacity = Math.max(16, funcMgr.getFunctionCount());
		long[] entries = new long[initialCapacity];
		int count = 0;

		FunctionIterator funcs = funcMgr.getFunctions(true);
		while (funcs.hasNext()) {
			if ((count & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				return new int[] { 0, 0 };
			}
			Function func = funcs.next();
			if (count == entries.length) {
				entries = Arrays.copyOf(entries, entries.length * 2);
			}
			entries[count++] = func.getEntryPoint().getOffset();
		}
		if (count == 0) {
			return new int[] { 0, 0 };
		}
		if (count < entries.length) {
			entries = Arrays.copyOf(entries, count);
		}
		Arrays.sort(entries);

		if (isArm64LittleEndian(program)) {
			return applyFastTailCallsArm64Parallel(program, entries, threads, monitor);
		}
		return applyFastTailCallsGeneric(program, entries, monitor);
	}

	private static boolean isArm64LittleEndian(Program program) {
		if (program == null || program.getLanguage() == null || program.getMemory() == null) {
			return false;
		}
		if (program.getMemory().isBigEndian()) {
			return false;
		}
		String proc = program.getLanguage().getProcessor().toString();
		return proc != null && proc.toUpperCase().contains("AARCH64");
	}

	private static int[] applyFastTailCallsArm64Parallel(
		Program program,
		long[] entries,
		int threads,
		TaskMonitor monitor
	) {
		int workerCount = Math.max(1, Math.min(threads, 32));
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		FunctionManager funcMgr = program.getFunctionManager();
		AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();

		List<MemoryBlock> execBlocks = new ArrayList<>();
		long totalExecBytes = 0L;
		for (MemoryBlock block : memory.getBlocks()) {
			if (block != null && block.isExecute() && block.isInitialized() && block.getSize() >= 4) {
				execBlocks.add(block);
				totalExecBytes += block.getSize();
			}
		}
		if (execBlocks.isEmpty()) {
			return new int[] { 0, 0 };
		}

		long sliceSize = Math.max(
			MIN_TAILCALL_SLICE_BYTES,
			Math.min(MAX_TAILCALL_SLICE_BYTES, (totalExecBytes + workerCount - 1) / workerCount)
		);
		sliceSize = (sliceSize + 3L) & ~3L;

		List<BlockSlice> slices = new ArrayList<>();
		for (MemoryBlock block : execBlocks) {
			long alignedSize = block.getSize() & ~3L;
			long pos = 0L;
			while (pos < alignedSize) {
				int len = (int) Math.min(sliceSize, alignedSize - pos);
				slices.add(new BlockSlice(block, pos, len));
				pos += len;
			}
		}

		List<TailCallCandidate> allCandidates = new ArrayList<>();
		int scanned = 0;

		if (workerCount == 1 || slices.size() == 1) {
			for (BlockSlice slice : slices) {
				if (monitor != null && monitor.isCancelled()) {
					break;
				}
				TailCallSliceResult res = scanArm64TailCallSlice(slice, entries, monitor);
				scanned += res.scanned;
				allCandidates.addAll(res.candidates);
			}
		}
		else {
			ExecutorService pool = Executors.newFixedThreadPool(Math.min(workerCount, slices.size()));
			boolean fallbackToSerial = false;
			try {
				List<Future<TailCallSliceResult>> futures = new ArrayList<>(slices.size());
				for (BlockSlice slice : slices) {
					Callable<TailCallSliceResult> task = () -> scanArm64TailCallSlice(slice, entries, monitor);
					futures.add(pool.submit(task));
				}
				for (Future<TailCallSliceResult> fut : futures) {
					TailCallSliceResult res = fut.get();
					scanned += res.scanned;
					allCandidates.addAll(res.candidates);
				}
			}
			catch (Exception ex) {
				if (ex instanceof InterruptedException) {
					Thread.currentThread().interrupt();
				}
				fallbackToSerial = true;
			}
			finally {
				shutdownAndAwaitTermination(pool);
			}
			if (fallbackToSerial) {
				// Fall back to sequential generic scan only after parallel workers have fully exited.
				return applyFastTailCallsGeneric(program, entries, monitor);
			}
		}

		if (allCandidates.isEmpty()) {
			return new int[] { 0, scanned };
		}

		allCandidates.sort(Comparator.comparingLong(c -> c.insnOffset));
		int marked = 0;
		Function currentFunc = null;

		for (int i = 0; i < allCandidates.size(); i++) {
			if ((i & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				break;
			}
			TailCallCandidate cand = allCandidates.get(i);
			Address insnAddr = defaultSpace.getAddress(cand.insnOffset);
			Instruction insn = listing.getInstructionAt(insnAddr);
			if (insn == null || insn.getFlowOverride() != FlowOverride.NONE) {
				continue;
			}
			FlowType flowType = insn.getFlowType();
			if (!flowType.isJump() || !flowType.isUnConditional() || flowType.isComputed()) {
				continue;
			}
			Address targetAddr = defaultSpace.getAddress(cand.targetOffset);
			if (funcMgr.getFunctionAt(targetAddr) == null) {
				continue;
			}
			if (currentFunc == null || !currentFunc.getBody().contains(insnAddr)) {
				currentFunc = funcMgr.getFunctionContaining(insnAddr);
			}
			if (currentFunc != null && currentFunc.getBody().contains(targetAddr)) {
				continue;
			}
			insn.setFlowOverride(FlowOverride.CALL_RETURN);
			marked++;
		}

		return new int[] { marked, scanned };
	}

	private static void shutdownAndAwaitTermination(ExecutorService pool) {
		pool.shutdownNow();
		boolean interrupted = Thread.interrupted();
		try {
			if (!pool.awaitTermination(30, TimeUnit.SECONDS)) {
				pool.shutdownNow();
				pool.awaitTermination(5, TimeUnit.SECONDS);
			}
		}
		catch (InterruptedException ie) {
			interrupted = true;
			pool.shutdownNow();
			try {
				pool.awaitTermination(5, TimeUnit.SECONDS);
			}
			catch (InterruptedException ignored) {
				// Best-effort drain before returning.
			}
		}
		finally {
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}

	private static TailCallSliceResult scanArm64TailCallSlice(
		BlockSlice slice,
		long[] entries,
		TaskMonitor monitor
	) {
		List<TailCallCandidate> candidates = new ArrayList<>();
		byte[] bytes = new byte[slice.length];
		try {
			int read = slice.block.getBytes(slice.block.getStart().add(slice.startOffset), bytes);
			if (read < 4) {
				return new TailCallSliceResult(candidates, 0);
			}
			int insnCount = read >>> 2;
			ByteBuffer bb = ByteBuffer.wrap(bytes, 0, insnCount << 2).order(ByteOrder.LITTLE_ENDIAN);
			long basePc = slice.block.getStart().getOffset() + slice.startOffset;

			for (int i = 0; i < insnCount; i++) {
				if ((i & 0xFFFF) == 0 && monitor != null && monitor.isCancelled()) {
					return new TailCallSliceResult(candidates, i);
				}
				int w = bb.getInt(i << 2);
				// ARM64 unconditional branch B imm26: top 6 bits == 000101 (0x14000000)
				if ((w & 0xFC000000) == 0x14000000) {
					long pc = basePc + ((long) i << 2);
					int imm26 = w & 0x03FFFFFF;
					long simm = ((long) imm26 << 38) >> 38;
					long target = pc + (simm << 2);
					if (target != pc && Arrays.binarySearch(entries, target) >= 0) {
						candidates.add(new TailCallCandidate(pc, target));
					}
				}
			}
			return new TailCallSliceResult(candidates, insnCount);
		}
		catch (MemoryAccessException ex) {
			return new TailCallSliceResult(candidates, 0);
		}
	}

	private static int[] applyFastTailCallsGeneric(
		Program program,
		long[] entries,
		TaskMonitor monitor
	) {
		FunctionManager funcMgr = program.getFunctionManager();
		Listing listing = program.getListing();
		Memory memory = program.getMemory();
		int marked = 0;
		int scanned = 0;
		Function currentFunc = null;

		for (MemoryBlock block : memory.getBlocks()) {
			if (!block.isExecute() || !block.isInitialized()) {
				continue;
			}
			AddressSet blockRange = new AddressSet(block.getStart(), block.getEnd());
			InstructionIterator insns = listing.getInstructions(blockRange, true);
			while (insns.hasNext()) {
				if ((scanned & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
					return new int[] { marked, scanned };
				}
				Instruction insn = insns.next();
				scanned++;

				FlowType flowType = insn.getFlowType();
				if (!flowType.isJump() || !flowType.isUnConditional() || flowType.isComputed()) {
					continue;
				}
				if (insn.getFlowOverride() != FlowOverride.NONE) {
					continue;
				}
				Address[] flows = insn.getFlows();
				if (flows == null || flows.length != 1) {
					continue;
				}
				Address target = flows[0];
				Address insnAddr = insn.getAddress();
				if (target == null || target.equals(insnAddr)) {
					continue;
				}
				if (Arrays.binarySearch(entries, target.getOffset()) < 0) {
					continue;
				}
				if (funcMgr.getFunctionAt(target) == null) {
					continue;
				}
				if (currentFunc == null || !currentFunc.getBody().contains(insnAddr)) {
					currentFunc = funcMgr.getFunctionContaining(insnAddr);
				}
				if (currentFunc != null && currentFunc.getBody().contains(target)) {
					continue;
				}
				insn.setFlowOverride(FlowOverride.CALL_RETURN);
				marked++;
			}
		}
		return new int[] { marked, scanned };
	}
}
