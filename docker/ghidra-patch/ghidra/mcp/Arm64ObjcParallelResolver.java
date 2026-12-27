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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.task.TaskMonitor;

/**
 * Parallel ARM64 Objective-C message call resolver.
 * <p>
 * Pre-filters functions in parallel at the raw machine-code level so pure Swift/C++ functions
 * without {@code _objc_msgSend} or {@code __objc_stubs} calls are skipped without touching
 * the decompiler or {@code Listing} iterator, extracts {@code (callAddr, selectorName)}
 * candidates using a lightweight register-state / backward-window pass, and applies EOL
 * comments in a single ascending-address pass on {@code ProgramDB}.
 */
public final class Arm64ObjcParallelResolver {

	private static final long PAC_ADDR_MASK = 0x0000FFFFFFFFFFFFL;
	private static final int MAX_SELECTOR_LEN = 256;
	private static final int MAX_CONTIGUOUS_FUNC_BYTES = 512 * 1024;

	private static final byte STATE_NONE = 0;
	private static final byte STATE_ADDR = 1;
	private static final byte STATE_SEL = 2;

	private Arm64ObjcParallelResolver() {
	}

	private static final class ResolvedCall {
		final long callOffset;
		final Address callAddr;
		final String selector;

		ResolvedCall(Address callAddr, String selector) {
			this.callAddr = callAddr;
			this.callOffset = callAddr.getOffset();
			this.selector = selector;
		}
	}

	private static final class ScanRangeResult {
		final List<ResolvedCall> candidates;
		final int scannedFunctions;
		final int skippedLargeFunctions;

		ScanRangeResult(
			List<ResolvedCall> candidates,
			int scannedFunctions,
			int skippedLargeFunctions
		) {
			this.candidates = candidates;
			this.scannedFunctions = scannedFunctions;
			this.skippedLargeFunctions = skippedLargeFunctions;
		}
	}

	private static Map<String, Object> buildStatsMap(
		int resolvedCalls,
		int scannedFunctions,
		boolean applicable,
		int skippedLargeFunctions
	) {
		Map<String, Object> stats = new LinkedHashMap<>(4);
		stats.put("resolved_calls", Integer.valueOf(resolvedCalls));
		stats.put("scanned_functions", Integer.valueOf(scannedFunctions));
		stats.put("applicable", Boolean.valueOf(applicable));
		stats.put("skipped_large_functions", Integer.valueOf(skippedLargeFunctions));
		return stats;
	}

	/**
	 * Resolves Objective-C selector names for {@code _objc_msgSend*} and {@code __objc_stubs}
	 * call sites across all functions in {@code program}.
	 *
	 * @param program target program (caller must hold an open transaction for applying comments)
	 * @param threads worker thread count ({@code <= 0} adapts to {@code availableProcessors()})
	 * @param monitor optional cancellation monitor
	 * @return two-element array {@code [resolvedCalls, scannedFunctions]}
	 * @throws Exception on worker execution error
	 */
	public static int[] resolve(Program program, int threads, TaskMonitor monitor) throws Exception {
		Map<String, Object> stats = resolveWithStats(program, threads, monitor);
		int resolved = ((Integer) stats.get("resolved_calls")).intValue();
		int scanned = ((Integer) stats.get("scanned_functions")).intValue();
		return new int[] { resolved, scanned };
	}

	/**
	 * Resolves Objective-C selector names and returns structured coverage statistics so callers
	 * can distinguish non-ObjC binaries ({@code applicable=false}) from unanalyzed/cancelled runs
	 * ({@code applicable=true, scanned_functions=0}) and real coverage.
	 *
	 * @param program target program (caller must hold an open transaction for applying comments)
	 * @param threads worker thread count ({@code <= 0} adapts to {@code availableProcessors()})
	 * @param monitor optional cancellation monitor
	 * @return map containing {@code resolved_calls} (Integer), {@code scanned_functions} (Integer),
	 *         {@code applicable} (Boolean), and {@code skipped_large_functions} (Integer)
	 * @throws Exception on worker execution error
	 */
	public static Map<String, Object> resolveWithStats(
		Program program,
		int threads,
		TaskMonitor monitor
	) throws Exception {
		if (monitor != null && monitor.isCancelled()) {
			return buildStatsMap(0, 0, true, 0);
		}
		int availProcs = Math.max(1, Runtime.getRuntime().availableProcessors());
		int workerCount = (threads <= 0) ? availProcs : Math.max(1, Math.min(threads, availProcs));
		FunctionManager funcMgr = program.getFunctionManager();
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();

		Map<Long, String> selrefMap = buildSelrefMap(memory, defaultSpace, monitor);
		if (monitor != null && monitor.isCancelled()) {
			return buildStatsMap(0, 0, true, 0);
		}
		Set<Long> msgSendTargets = new HashSet<>();
		Map<Long, String> stubSelectorMap = new HashMap<>();
		collectMsgSendAndStubs(program, memory, selrefMap, msgSendTargets, stubSelectorMap, monitor);
		if (monitor != null && monitor.isCancelled()) {
			return buildStatsMap(0, 0, true, 0);
		}

		List<Function> functions = new ArrayList<>(Math.max(16, funcMgr.getFunctionCount()));
		FunctionIterator fnIt = funcMgr.getFunctions(true);
		int collectIdx = 0;
		while (fnIt.hasNext()) {
			if ((collectIdx++ & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				return buildStatsMap(0, 0, true, 0);
			}
			Function fn = fnIt.next();
			if (fn != null && !fn.isExternal()) {
				functions.add(fn);
			}
		}

		int totalFunctions = functions.size();
		if (totalFunctions == 0) {
			// Unanalyzed or functionless program: do not claim inapplicable or covered.
			return buildStatsMap(0, 0, true, 0);
		}
		if (msgSendTargets.isEmpty() && stubSelectorMap.isEmpty()) {
			// Program has analyzed functions but zero ObjC msgSend symbols/stubs -> not applicable.
			return buildStatsMap(0, 0, false, 0);
		}

		// Phase B: parallel pre-filter and candidate extraction (read-only on Memory).
		List<ResolvedCall> allCandidates = new ArrayList<>();
		int scannedFunctions = 0;
		int skippedLargeFunctions = 0;
		if (workerCount == 1 || totalFunctions < 64) {
			ScanRangeResult res = scanFunctionRange(
				functions,
				0,
				totalFunctions,
				memory,
				defaultSpace,
				msgSendTargets,
				stubSelectorMap,
				selrefMap,
				monitor
			);
			allCandidates.addAll(res.candidates);
			scannedFunctions += res.scannedFunctions;
			skippedLargeFunctions += res.skippedLargeFunctions;
		}
		else {
			int actualWorkers = Math.min(workerCount, totalFunctions);
			ExecutorService pool = Executors.newFixedThreadPool(actualWorkers);
			try {
				List<Future<ScanRangeResult>> futures = new ArrayList<>(actualWorkers);
				int chunkSize = (totalFunctions + actualWorkers - 1) / actualWorkers;
				for (int start = 0; start < totalFunctions; start += chunkSize) {
					final int from = start;
					final int to = Math.min(totalFunctions, start + chunkSize);
					Callable<ScanRangeResult> task = () -> scanFunctionRange(
						functions,
						from,
						to,
						memory,
						defaultSpace,
						msgSendTargets,
						stubSelectorMap,
						selrefMap,
						monitor
					);
					futures.add(pool.submit(task));
				}
				for (Future<ScanRangeResult> fut : futures) {
					ScanRangeResult res = fut.get();
					allCandidates.addAll(res.candidates);
					scannedFunctions += res.scannedFunctions;
					skippedLargeFunctions += res.skippedLargeFunctions;
				}
			}
			finally {
				shutdownAndAwaitTermination(pool);
			}
		}

		if (monitor != null && monitor.isCancelled()) {
			return buildStatsMap(0, 0, true, skippedLargeFunctions);
		}
		if (allCandidates.isEmpty()) {
			return buildStatsMap(0, scannedFunctions, true, skippedLargeFunctions);
		}

		// Phase C: single ordered pass on ProgramDB (ascending call address).
		allCandidates.sort(Comparator.comparingLong(c -> c.callOffset));
		int resolved = 0;
		long lastAppliedOffset = Long.MIN_VALUE;
		for (int i = 0; i < allCandidates.size(); i++) {
			if ((i & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				return buildStatsMap(resolved, 0, true, skippedLargeFunctions);
			}
			ResolvedCall rc = allCandidates.get(i);
			if (i > 0 && rc.callOffset == lastAppliedOffset) {
				continue;
			}
			CodeUnit cu = listing.getCodeUnitAt(rc.callAddr);
			if (cu == null) {
				continue;
			}
			String tag = "objc_msgSend: " + rc.selector;
			String existing = cu.getComment(CommentType.EOL);
			if (hasSelectorComment(existing, rc.selector)) {
				lastAppliedOffset = rc.callOffset;
				continue;
			}
			if (existing == null || existing.isBlank()) {
				cu.setComment(CommentType.EOL, tag);
			}
			else {
				cu.setComment(CommentType.EOL, existing + " | " + tag);
			}
			lastAppliedOffset = rc.callOffset;
			resolved++;
		}

		return buildStatsMap(resolved, scannedFunctions, true, skippedLargeFunctions);
	}

	static boolean hasSelectorComment(String existing, String selector) {
		if (existing == null || existing.isBlank() || selector == null || selector.isEmpty()) {
			return false;
		}
		String fullTag = "objc_msgSend: " + selector;
		int start = 0;
		int len = existing.length();
		while (start <= len) {
			int sep = existing.indexOf('|', start);
			int end = (sep < 0) ? len : sep;
			String segment = existing.substring(start, end).trim();
			if (segment.equals(fullTag) || segment.equals(selector)) {
				return true;
			}
			if (sep < 0) {
				break;
			}
			start = sep + 1;
		}
		return false;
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
				// Best-effort drain.
			}
		}
		finally {
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}

	private static Map<Long, String> buildSelrefMap(
		Memory memory,
		AddressSpace defaultSpace,
		TaskMonitor monitor
	) {
		Map<Long, String> map = new HashMap<>();
		for (MemoryBlock block : memory.getBlocks()) {
			if (block == null || !block.isInitialized()) {
				continue;
			}
			if (!"__objc_selrefs".equals(block.getName())) {
				continue;
			}
			long size = block.getSize();
			if (size < 8 || size > 64L * 1024L * 1024L) {
				continue;
			}
			byte[] raw = new byte[(int) size];
			try {
				block.getBytes(block.getStart(), raw);
			}
			catch (MemoryAccessException ex) {
				continue;
			}
			ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
			long baseOffset = block.getStart().getOffset();
			int count = (int) (size / 8L);
			for (int i = 0; i < count; i++) {
				if ((i & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
					return map;
				}
				long ptr = bb.getLong(i * 8);
				if (ptr == 0L) {
					continue;
				}
				String sel = readSelectorAt(memory, defaultSpace, ptr);
				if (sel != null) {
					map.put(baseOffset + ((long) i * 8L), sel);
				}
			}
		}
		return map;
	}

	private static String readSelectorAt(Memory memory, AddressSpace space, long ptr) {
		String s = readCString(memory, space, ptr);
		if (s != null) {
			return s;
		}
		long masked = ptr & PAC_ADDR_MASK;
		if (masked != 0L && masked != ptr) {
			return readCString(memory, space, masked);
		}
		return null;
	}

	private static String readCString(Memory memory, AddressSpace space, long offset) {
		try {
			Address addr = space.getAddress(offset);
			if (!memory.contains(addr)) {
				return null;
			}
			byte[] buf = new byte[MAX_SELECTOR_LEN];
			int read = memory.getBytes(addr, buf, 0, buf.length);
			int len = 0;
			while (len < read && buf[len] != 0) {
				int b = buf[len] & 0xFF;
				if (b < 0x20 || b >= 0x7F) {
					return null;
				}
				len++;
			}
			if (len == 0 || len == read) {
				return null;
			}
			return new String(buf, 0, len, StandardCharsets.US_ASCII);
		}
		catch (Exception ex) {
			return null;
		}
	}

	private static void collectMsgSendAndStubs(
		Program program,
		Memory memory,
		Map<Long, String> selrefMap,
		Set<Long> msgSendTargets,
		Map<Long, String> stubSelectorMap,
		TaskMonitor monitor
	) {
		ReferenceManager refMgr = program.getReferenceManager();
		FunctionManager funcMgr = program.getFunctionManager();

		// 1. Scan symbols for _objc_msgSend* and _objc_msgSend$<selector> stubs.
		SymbolIterator symIt = program.getSymbolTable().getAllSymbols(true);
		int seen = 0;
		while (symIt.hasNext()) {
			if ((seen++ & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				return;
			}
			Symbol sym = symIt.next();
			String name = sym.getName();
			if (name == null) {
				continue;
			}
			Address addr = sym.getAddress();
			if (addr == null) {
				continue;
			}
			String stubSel = extractSelectorFromStubName(name);
			if (stubSel != null) {
				stubSelectorMap.put(addr.getOffset(), stubSel);
				continue;
			}
			if (isObjcMsgSendName(name)) {
				msgSendTargets.add(addr.getOffset());
				// Also include 1-hop stubs referencing this symbol.
				ReferenceIterator refs = refMgr.getReferencesTo(addr);
				while (refs.hasNext()) {
					Reference ref = refs.next();
					Address from = ref.getFromAddress();
					if (from == null) {
						continue;
					}
					MemoryBlock blk = memory.getBlock(from);
					if (blk != null && isStubBlockName(blk.getName())) {
						Function stubFn = funcMgr.getFunctionContaining(from);
						if (stubFn != null && stubFn.getEntryPoint() != null) {
							msgSendTargets.add(stubFn.getEntryPoint().getOffset());
						}
					}
				}
			}
		}

		// 2. Decode unnamed __objc_stubs functions via lightweight ADRP+LDR into __objc_selrefs.
		for (MemoryBlock block : memory.getBlocks()) {
			if (block == null || !block.isInitialized() || !"__objc_stubs".equals(block.getName())) {
				continue;
			}
			FunctionIterator fnIt = funcMgr.getFunctions(block.getStart(), true);
			while (fnIt.hasNext()) {
				Function fn = fnIt.next();
				if (fn == null || fn.getEntryPoint() == null) {
					break;
				}
				if (!block.contains(fn.getEntryPoint())) {
					break;
				}
				long entryOff = fn.getEntryPoint().getOffset();
				if (stubSelectorMap.containsKey(entryOff)) {
					continue;
				}
				String fromName = extractSelectorFromStubName(fn.getName());
				if (fromName != null) {
					stubSelectorMap.put(entryOff, fromName);
					continue;
				}
				String decoded = decodeObjcStubSelector(fn, memory, selrefMap);
				if (decoded != null) {
					stubSelectorMap.put(entryOff, decoded);
				}
			}
		}
	}

	private static String decodeObjcStubSelector(
		Function stubFn,
		Memory memory,
		Map<Long, String> selrefMap
	) {
		Address start = stubFn.getEntryPoint();
		long byteLen = Math.min(64L, stubFn.getBody().getNumAddresses());
		if (byteLen < 8) {
			return null;
		}
		byte[] bytes = new byte[(int) (byteLen & ~3L)];
		try {
			memory.getBytes(start, bytes);
		}
		catch (MemoryAccessException ex) {
			return null;
		}
		ByteBuffer bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		long[] regVal = new long[32];
		boolean[] regValid = new boolean[32];
		long basePc = start.getOffset();
		int count = bytes.length >>> 2;
		for (int i = 0; i < count; i++) {
			long pc = basePc + ((long) i << 2);
			int w = bb.getInt(i << 2);
			if ((w & 0x9F000000) == 0x90000000) {
				int rd = w & 0x1F;
				if (rd != 31) {
					int imm21 = (((w >>> 5) & 0x7FFFF) << 2) | ((w >>> 29) & 0x3);
					long simm = ((long) imm21 << 43) >> 43;
					regVal[rd] = (pc & ~0xFFFL) + (simm << 12);
					regValid[rd] = true;
				}
			}
			else if ((w & 0x3B000000) == 0x39000000) {
				int size = (w >>> 30) & 0x3;
				int v = (w >>> 26) & 0x1;
				int opc = (w >>> 22) & 0x3;
				if (v == 0 && size == 3 && opc == 1) {
					int rn = (w >>> 5) & 0x1F;
					if (rn != 31 && regValid[rn]) {
						long target = regVal[rn] + ((long) ((w >>> 10) & 0xFFF) << 3);
						String sel = selrefMap.get(target);
						if (sel != null) {
							return sel;
						}
					}
				}
			}
		}
		return null;
	}

	private static String extractSelectorFromStubName(String name) {
		int idx = name.indexOf("objc_msgSend$");
		if (idx < 0) {
			return null;
		}
		String sel = name.substring(idx + "objc_msgSend$".length());
		return sel.isEmpty() ? null : sel;
	}

	private static boolean isObjcMsgSendName(String name) {
		return name.startsWith("_objc_msgSend") || name.startsWith("objc_msgSend");
	}

	private static boolean isStubBlockName(String name) {
		return "__stubs".equals(name) || "__auth_stubs".equals(name) || "__objc_stubs".equals(name);
	}

	private static ScanRangeResult scanFunctionRange(
		List<Function> functions,
		int fromIdx,
		int toIdx,
		Memory memory,
		AddressSpace defaultSpace,
		Set<Long> msgSendTargets,
		Map<Long, String> stubSelectorMap,
		Map<Long, String> selrefMap,
		TaskMonitor monitor
	) {
		List<ResolvedCall> results = new ArrayList<>();
		int scannedFunctions = 0;
		int skippedLargeFunctions = 0;
		long[] regVal = new long[32];
		byte[] regState = new byte[32];
		String[] regSel = new String[32];

		for (int i = fromIdx; i < toIdx; i++) {
			if ((i & 0x3FF) == 0 && monitor != null && monitor.isCancelled()) {
				break;
			}
			Function fn = functions.get(i);
			AddressSetView body = fn.getBody();
			if (body == null || body.isEmpty()) {
				continue;
			}

			boolean skippedLarge = false;
			boolean scannedAnyRange = false;
			AddressRangeIterator rangeIt = body.getAddressRanges(true);
			while (rangeIt.hasNext()) {
				AddressRange range = rangeIt.next();
				long rangeLen = range.getLength();
				if (rangeLen > MAX_CONTIGUOUS_FUNC_BYTES) {
					skippedLarge = true;
					continue;
				}
				if (rangeLen < 4) {
					continue;
				}
				int alignedLen = (int) (rangeLen & ~3L);
				byte[] bytes = new byte[alignedLen];
				try {
					int read = memory.getBytes(range.getMinAddress(), bytes);
					if (read < 4) {
						continue;
					}
					alignedLen = read & ~3;
				}
				catch (MemoryAccessException ex) {
					continue;
				}
				scannedAnyRange = true;

				ByteBuffer bb = ByteBuffer.wrap(bytes, 0, alignedLen).order(ByteOrder.LITTLE_ENDIAN);
				long basePc = range.getMinAddress().getOffset();
				int insnCount = alignedLen >>> 2;

				// Fast word-level pre-filter: skip ~85% pure Swift/C++ functions with zero ObjC calls.
				if (!containsObjcBranch(bb, basePc, insnCount, msgSendTargets, stubSelectorMap)) {
					continue;
				}

				// Lightweight register-state extraction across the function range.
				boolean[] isBranchTarget = collectLocalBranchTargets(bb, insnCount);
				Arrays.fill(regState, STATE_NONE);
				Arrays.fill(regSel, null);

				for (int idx = 0; idx < insnCount; idx++) {
					if (isBranchTarget[idx]) {
						Arrays.fill(regState, STATE_NONE);
						Arrays.fill(regSel, null);
					}
					long pc = basePc + ((long) idx << 2);
					int w = bb.getInt(idx << 2);

					// Direct BL imm26 or tail-call B imm26
					boolean isBl = (w & 0xFC000000) == 0x94000000;
					if (isBl || (w & 0xFC000000) == 0x14000000) {
						long target = decodeBranchTarget(pc, w);
						String stubSel = stubSelectorMap.get(target);
						if (stubSel != null) {
							results.add(new ResolvedCall(defaultSpace.getAddress(pc), stubSel));
						}
						else if (msgSendTargets.contains(target)) {
							String sel = (regState[1] == STATE_SEL) ? regSel[1] : null;
							if (sel != null) {
								results.add(new ResolvedCall(defaultSpace.getAddress(pc), sel));
							}
						}
						if (isBl) {
							clearCallerSaved(regState, regSel);
						}
						else {
							// Unconditional B does not fall through to pc + 4.
							Arrays.fill(regState, STATE_NONE);
							Arrays.fill(regSel, null);
						}
						continue;
					}

					// ADRP Xd, #imm21
					if ((w & 0x9F000000) == 0x90000000) {
						int rd = w & 0x1F;
						if (rd != 31) {
							int imm21 = (((w >>> 5) & 0x7FFFF) << 2) | ((w >>> 29) & 0x3);
							long simm = ((long) imm21 << 43) >> 43;
							regVal[rd] = (pc & ~0xFFFL) + (simm << 12);
							regState[rd] = STATE_ADDR;
							regSel[rd] = null;
						}
						continue;
					}

					// ADR Xd, #imm21
					if ((w & 0x9F000000) == 0x10000000) {
						int rd = w & 0x1F;
						if (rd != 31) {
							int imm21 = (((w >>> 5) & 0x7FFFF) << 2) | ((w >>> 29) & 0x3);
							long simm = ((long) imm21 << 43) >> 43;
							regVal[rd] = pc + simm;
							regState[rd] = STATE_ADDR;
							regSel[rd] = null;
						}
						continue;
					}

					// ADD Xd, Xn, #imm12{, LSL #12} (64-bit)
					if ((w & 0xFF800000) == 0x91000000) {
						int rd = w & 0x1F;
						int rn = (w >>> 5) & 0x1F;
						if (rd != 31) {
							if (rn != 31 && regState[rn] == STATE_ADDR) {
								long imm = (w >>> 10) & 0xFFFL;
								if ((w & 0x00400000) != 0) {
									imm <<= 12;
								}
								regVal[rd] = regVal[rn] + imm;
								regState[rd] = STATE_ADDR;
								regSel[rd] = null;
							}
							else {
								invalidateReg(regState, regSel, rd);
							}
						}
						continue;
					}

					// LDR unsigned offset (only 64-bit LDR can load a selector from __objc_selrefs)
					if ((w & 0x3B000000) == 0x39000000) {
						int size = (w >>> 30) & 0x3;
						int v = (w >>> 26) & 0x1;
						int opc = (w >>> 22) & 0x3;
						boolean isPrefetch = (v == 0 && size == 3 && opc == 2);
						boolean isStore = (v == 0) ? (opc == 0) : ((opc & 1) == 0);
						if (!isPrefetch && !isStore && v == 0) {
							int rt = w & 0x1F;
							int rn = (w >>> 5) & 0x1F;
							if (rt != 31) {
								String sel = null;
								if (size == 3 && opc == 1 && rn != 31 && regState[rn] == STATE_ADDR) {
									long target = regVal[rn] + ((long) ((w >>> 10) & 0xFFF) << 3);
									sel = selrefMap.get(target);
								}
								if (sel != null) {
									regState[rt] = STATE_SEL;
									regSel[rt] = sel;
								}
								else {
									invalidateReg(regState, regSel, rt);
								}
							}
						}
						continue;
					}

					// LDR literal (PC-relative 64-bit selref or GPR load invalidation)
					if ((w & 0x3B000000) == 0x18000000) {
						int size = (w >>> 30) & 0x3;
						int v = (w >>> 26) & 0x1;
						if (v == 0 && size != 3) {
							int rt = w & 0x1F;
							if (rt != 31) {
								String sel = null;
								if (size == 1) {
									int imm19 = (w >>> 5) & 0x7FFFF;
									long simm = ((long) imm19 << 45) >> 45;
									sel = selrefMap.get(pc + (simm << 2));
								}
								if (sel != null) {
									regState[rt] = STATE_SEL;
									regSel[rt] = sel;
								}
								else {
									invalidateReg(regState, regSel, rt);
								}
							}
						}
						continue;
					}

					// MOV Xd, Xm (ORR Xd, XZR, Xm)
					if ((w & 0xFFE0FFE0) == 0xAA0003E0) {
						int rd = w & 0x1F;
						int rm = (w >>> 16) & 0x1F;
						if (rd != 31) {
							if (rm != 31) {
								regVal[rd] = regVal[rm];
								regState[rd] = regState[rm];
								regSel[rd] = regSel[rm];
							}
							else {
								invalidateReg(regState, regSel, rd);
							}
						}
						continue;
					}

					// BLR / BLRAA / BLRAB / BLRAAZ / BLRABZ -> clear caller-saved
					if (isIndirectCall(w)) {
						clearCallerSaved(regState, regSel);
						continue;
					}

					// RET / ERET / BR / BRAA / BRAB -> non-fallthrough barrier, clear all registers
					if ((w & 0xFE000000) == 0xD6000000) {
						Arrays.fill(regState, STATE_NONE);
						Arrays.fill(regSel, null);
						continue;
					}

					// Clobber tracked GPR destinations on all other GPR-writing instructions
					invalidateUnhandledGprWrites(w, regState, regSel);
				}
			}
			if (skippedLarge) {
				skippedLargeFunctions++;
			}
			if (scannedAnyRange) {
				scannedFunctions++;
			}
		}
		return new ScanRangeResult(results, scannedFunctions, skippedLargeFunctions);
	}

	private static void invalidateReg(byte[] regState, String[] regSel, int reg) {
		if (reg >= 0 && reg < 31) {
			regState[reg] = STATE_NONE;
			regSel[reg] = null;
		}
	}

	private static void clearCallerSaved(byte[] regState, String[] regSel) {
		for (int r = 0; r <= 18; r++) {
			regState[r] = STATE_NONE;
			regSel[r] = null;
		}
		regState[30] = STATE_NONE;
		regSel[30] = null;
	}

	private static boolean isIndirectCall(int w) {
		return (w & 0xFFFFFC1F) == 0xD63F0000      // BLR Xn
			|| (w & 0xFFFFF81F) == 0xD63F081F      // BLRAAZ Xn, BLRABZ Xn
			|| (w & 0xFFFFF800) == 0xD73F0800;     // BLRAA Xn, Xm, BLRAB Xn, Xm
	}

	private static boolean[] collectLocalBranchTargets(ByteBuffer bb, int insnCount) {
		boolean[] targets = new boolean[insnCount];
		for (int idx = 0; idx < insnCount; idx++) {
			int w = bb.getInt(idx << 2);
			long wordOff;
			if ((w & 0xFC000000) == 0x14000000) {
				wordOff = (((long) (w & 0x03FFFFFF)) << 38) >> 38;
			}
			else if ((w & 0xFF000010) == 0x54000000 || (w & 0x7E000000) == 0x34000000) {
				wordOff = (((long) ((w >>> 5) & 0x7FFFF)) << 45) >> 45;
			}
			else if ((w & 0x7E000000) == 0x36000000) {
				wordOff = (((long) ((w >>> 5) & 0x3FFF)) << 50) >> 50;
			}
			else {
				continue;
			}
			long dstIdx = (long) idx + wordOff;
			if (dstIdx >= 0 && dstIdx < insnCount) {
				targets[(int) dstIdx] = true;
			}
		}
		return targets;
	}

	private static void invalidateUnhandledGprWrites(int w, byte[] regState, String[] regSel) {
		// 1. Data Processing - Immediate (ADD/SUB/ADDG/SUBG, logical imm, MOVZ/MOVN/MOVK, bitfield, extract)
		if ((w & 0x1C000000) == 0x10000000) {
			invalidateReg(regState, regSel, w & 0x1F);
			return;
		}
		// 2. Data Processing - Register (logical, add/sub, adc/sbc, CSEL, 1/2/3-source; exclude CCMP/CCMN)
		if ((w & 0x0E000000) == 0x0A000000) {
			if ((w & 0x1FE00000) != 0x1A400000) {
				invalidateReg(regState, regSel, w & 0x1F);
			}
			return;
		}
		// 3. MRS / SYSL reading system register into Xt
		if ((w & 0xFFF00000) == 0xD5300000 || (w & 0xFFF80000) == 0xD5280000) {
			invalidateReg(regState, regSel, w & 0x1F);
			return;
		}
		// 4. Scalar FP -> GPR conversions/FMOV & SIMD UMOV/SMOV -> GPR
		if ((w & 0x5F20FC00) == 0x1E200000) {
			int op = (w >>> 16) & 0x7;
			if (op == 0 || op == 1 || op == 4 || op == 5 || (op == 6 && (((w >>> 19) & 0x3) <= 1))) {
				invalidateReg(regState, regSel, w & 0x1F);
			}
			return;
		}
		if ((w & 0xBFE0FC00) == 0x0E003C00 || (w & 0xBFE0FC00) == 0x0E002C00) {
			invalidateReg(regState, regSel, w & 0x1F);
			return;
		}
		// 5. Loads, writeback stores, LSE atomics, and exclusives
		if ((w & 0x0A000000) != 0x08000000) {
			return;
		}
		int v = (w >>> 26) & 0x1;
		// LDP / STP
		if ((w & 0x3A000000) == 0x28000000) {
			if (((w >>> 30) & 0x3) == 3) {
				return;
			}
			if (v == 0 && ((w >>> 22) & 0x1) != 0) {
				invalidateReg(regState, regSel, w & 0x1F);
				invalidateReg(regState, regSel, (w >>> 10) & 0x1F);
			}
			int mode = (w >>> 23) & 0x3;
			if (mode == 1 || mode == 3) {
				invalidateReg(regState, regSel, (w >>> 5) & 0x1F);
			}
			return;
		}
		// STLUR / LDAPUR
		if ((w & 0x3F200C00) == 0x19000000) {
			if (((w >>> 22) & 0x3) != 0) {
				invalidateReg(regState, regSel, w & 0x1F);
			}
			return;
		}
		// LSE Atomics & LDAPR
		if ((w & 0x3F200C00) == 0x38200000) {
			invalidateReg(regState, regSel, w & 0x1F);
			return;
		}
		// Unscaled / pre / post / reg / PAC LDR/STR
		if ((w & 0x3B000000) == 0x38000000) {
			int size = (w >>> 30) & 0x3;
			int opc = (w >>> 22) & 0x3;
			if ((w & 0x00200000) == 0) {
				int op2 = (w >>> 10) & 0x3;
				boolean isPrefetch = (v == 0 && size == 3 && opc == 2 && op2 == 0);
				if (!isPrefetch && v == 0 && opc != 0) {
					invalidateReg(regState, regSel, w & 0x1F);
				}
				if (op2 == 1 || op2 == 3) {
					invalidateReg(regState, regSel, (w >>> 5) & 0x1F);
				}
			}
			else if ((w & 0x00000C00) == 0x00000800) {
				boolean isPrefetch = (v == 0 && size == 3 && opc == 2);
				if (!isPrefetch && v == 0 && opc != 0) {
					invalidateReg(regState, regSel, w & 0x1F);
				}
			}
			else if ((w & 0xFF200400) == 0xF8200400) {
				invalidateReg(regState, regSel, w & 0x1F);
				if (((w >>> 11) & 0x1) != 0) {
					invalidateReg(regState, regSel, (w >>> 5) & 0x1F);
				}
			}
			return;
		}
		// Exclusive / LDAR / STXR / CAS / CASP
		if ((w & 0x3F000000) == 0x08000000) {
			int o2 = (w >>> 23) & 0x1;
			int lBit = (w >>> 22) & 0x1;
			int o1 = (w >>> 21) & 0x1;
			int rs = (w >>> 16) & 0x1F;
			if (o2 == 1 && o1 == 1) {
				invalidateReg(regState, regSel, rs);
			}
			else if (((w >>> 31) & 0x1) == 0 && o2 == 0 && o1 == 1) {
				invalidateReg(regState, regSel, rs);
				invalidateReg(regState, regSel, (rs + 1) & 0x1F);
			}
			else if (lBit == 0) {
				if (o2 == 0) {
					invalidateReg(regState, regSel, rs);
				}
			}
			else {
				invalidateReg(regState, regSel, w & 0x1F);
				if (o1 == 1) {
					invalidateReg(regState, regSel, (w >>> 10) & 0x1F);
				}
			}
		}
	}

	private static boolean containsObjcBranch(
		ByteBuffer bb,
		long basePc,
		int insnCount,
		Set<Long> msgSendTargets,
		Map<Long, String> stubSelectorMap
	) {
		for (int idx = 0; idx < insnCount; idx++) {
			int w = bb.getInt(idx << 2);
			int op = w & 0xFC000000;
			if (op == 0x94000000 || op == 0x14000000) {
				long target = decodeBranchTarget(basePc + ((long) idx << 2), w);
				if (msgSendTargets.contains(target) || stubSelectorMap.containsKey(target)) {
					return true;
				}
			}
		}
		return false;
	}

	private static long decodeBranchTarget(long pc, int w) {
		int imm26 = w & 0x03FFFFFF;
		long simm = ((long) imm26 << 38) >> 38;
		return pc + (simm << 2);
	}
}
