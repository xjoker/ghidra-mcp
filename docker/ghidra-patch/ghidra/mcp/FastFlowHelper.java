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

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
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
 * Runs in a single linear pass inside the JVM without JPype per-symbol/per-instruction overhead.
 */
public final class FastFlowHelper {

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
	 * Scans the symbol table once and marks known C/ObjC/Swift noreturn functions and their
	 * 1-hop stub thunks in {@code __stubs}/{@code __auth_stubs} as non-returning.
	 *
	 * @param program target program (caller must hold an open transaction)
	 * @param monitor optional task monitor for cancellation
	 * @return number of functions newly marked {@code setNoReturn(true)}
	 */
	public static int premarkNoReturn(Program program, TaskMonitor monitor) {
		FunctionManager funcMgr = program.getFunctionManager();
		ReferenceManager refMgr = program.getReferenceManager();
		Memory memory = program.getMemory();
		Set<Address> visited = new HashSet<>();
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
			if (func != null && !func.hasNoReturn()) {
				func.setNoReturn(true);
				marked++;
			}
			ReferenceIterator refs = refMgr.getReferencesTo(addr);
			while (refs.hasNext()) {
				Reference ref = refs.next();
				Address fromAddr = ref.getFromAddress();
				if (fromAddr == null || !isStubBlock(memory.getBlock(fromAddr))) {
					continue;
				}
				Function stubFunc = funcMgr.getFunctionContaining(fromAddr);
				if (stubFunc != null && !stubFunc.hasNoReturn()) {
					stubFunc.setNoReturn(true);
					marked++;
				}
			}
		}
		return marked;
	}

	/**
	 * Scans executable memory blocks sequentially and marks unconditional branch instructions
	 * targeting another known function entry outside the current function body with
	 * {@link FlowOverride#CALL_RETURN}.
	 *
	 * @param program target program (caller must hold an open transaction)
	 * @param monitor optional task monitor for cancellation
	 * @return two-element array {@code [marked, scanned]}
	 */
	public static int[] applyFastTailCalls(Program program, TaskMonitor monitor) {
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
