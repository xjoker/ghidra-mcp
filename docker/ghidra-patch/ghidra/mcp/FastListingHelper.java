package ghidra.mcp;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure read-only JVM helper using only public Ghidra 12.2 APIs to batch
 * instruction listing, control-flow graph extraction, and bulk address-to-name
 * resolution in a single JPype/JNI call.
 */
public final class FastListingHelper {

    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private FastListingHelper() {}

    private static void appendJsonString(StringBuilder sb, String value) {
        if (value == null) {
            sb.append("null");
            return;
        }
        sb.append('"');
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append("\\u00");
                        sb.append(HEX_DIGITS[(ch >>> 4) & 0x0F]);
                        sb.append(HEX_DIGITS[ch & 0x0F]);
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static String toHex(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        char[] hex = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            hex[i * 2] = HEX_DIGITS[v >>> 4];
            hex[i * 2 + 1] = HEX_DIGITS[v & 0x0F];
        }
        return new String(hex);
    }

    private static void appendInstructionCompactJson(
            StringBuilder sb, Instruction insn, boolean includeTextAndBytes) {
        sb.append("{\"address\":");
        appendJsonString(sb, insn.getAddress().toString());
        sb.append(",\"mnemonic\":");
        appendJsonString(sb, insn.getMnemonicString());
        sb.append(",\"operands\":[");
        int numOps = insn.getNumOperands();
        for (int i = 0; i < numOps; i++) {
            if (i > 0) {
                sb.append(',');
            }
            String rep = insn.getDefaultOperandRepresentation(i);
            appendJsonString(sb, rep == null ? "" : rep);
        }
        sb.append(']');
        if (includeTextAndBytes) {
            sb.append(",\"text\":");
            appendJsonString(sb, insn.toString());
        }
        sb.append(",\"length\":");
        sb.append(insn.getLength());
        if (includeTextAndBytes) {
            String bytesHex = "";
            try {
                bytesHex = toHex(insn.getBytes());
            } catch (MemoryAccessException ignored) {
                bytesHex = "";
            }
            sb.append(",\"bytes_hex\":");
            appendJsonString(sb, bytesHex);
        }
        sb.append('}');
    }

    /**
     * Iterates instructions in [startAddr, endAddr] inside the JVM and returns a
     * compact JSON array of {address, mnemonic, operands, text, length, bytes_hex}.
     */
    public static String exportInstructionsJson(
            Program program, Address startAddr, Address endAddr, int limit) {
        if (program == null || limit <= 0) {
            return "[]";
        }
        Listing listing = program.getListing();
        InstructionIterator iter;
        if (startAddr != null && endAddr != null) {
            if (!startAddr.getAddressSpace().equals(endAddr.getAddressSpace())
                    || startAddr.compareTo(endAddr) > 0) {
                return "[]";
            }
            iter = listing.getInstructions(new AddressSet(startAddr, endAddr), true);
        } else if (startAddr != null) {
            iter = listing.getInstructions(startAddr, true);
        } else if (endAddr != null) {
            Address minAddr = program.getMinAddress();
            if (minAddr == null
                    || !minAddr.getAddressSpace().equals(endAddr.getAddressSpace())
                    || minAddr.compareTo(endAddr) > 0) {
                return "[]";
            }
            iter = listing.getInstructions(new AddressSet(minAddr, endAddr), true);
        } else {
            iter = listing.getInstructions(true);
        }

        StringBuilder sb = new StringBuilder(Math.min(limit, 1024) * 96);
        sb.append('[');
        int count = 0;
        while (iter.hasNext() && count < limit) {
            Instruction insn = iter.next();
            if (insn == null) {
                continue;
            }
            if (count > 0) {
                sb.append(',');
            }
            appendInstructionCompactJson(sb, insn, true);
            count++;
        }
        sb.append(']');
        return sb.toString();
    }

    /**
     * Cursor-based paged instruction export: jumps directly to {@code cursorAddr}
     * via {@code listing.getInstructions(cursorAddr, true)} without linear offset
     * skipping, and returns {@code next_address} for O(1)-seek deep pagination.
     */
    public static String exportInstructionsPageJson(
            Program program, Address cursorAddr, int limit) {
        return exportInstructionsPageJson(program, cursorAddr, 0, limit);
    }

    /**
     * Paged instruction export matching instructions_list contract: computes
     * effective_address, exact_start, skipped_bytes on the first instruction,
     * skips {@code offset} instructions inside the JVM before serializing
     * {@code limit} rows, and includes {@code next_address} for cursor-based pagination.
     */
    public static String exportInstructionsPageJson(
            Program program, Address startAddr, int offset, int limit) {
        if (program == null) {
            return emptyPageJson(null);
        }
        Listing listing = program.getListing();
        InstructionIterator iter =
                (startAddr == null)
                        ? listing.getInstructions(true)
                        : listing.getInstructions(startAddr, true);
        return exportInstructionsPageJsonInternal(iter, startAddr, offset, limit);
    }

    /**
     * Ranged paged instruction export matching instructions_list contract for
     * bounded {@code [startAddr, endAddr]} queries in a single JNI call.
     */
    public static String exportInstructionsPageJson(
            Program program, Address startAddr, Address endAddr, int offset, int limit) {
        if (program == null) {
            return emptyPageJson(null);
        }
        if (endAddr == null) {
            return exportInstructionsPageJson(program, startAddr, offset, limit);
        }
        Listing listing = program.getListing();
        InstructionIterator iter;
        if (startAddr != null) {
            if (!startAddr.getAddressSpace().equals(endAddr.getAddressSpace())
                    || startAddr.compareTo(endAddr) > 0) {
                return emptyPageJson(startAddr);
            }
            iter = listing.getInstructions(new AddressSet(startAddr, endAddr), true);
        } else {
            Address minAddr = endAddr.getAddressSpace().getMinAddress();
            if (minAddr == null || minAddr.compareTo(endAddr) > 0) {
                return emptyPageJson(null);
            }
            iter = listing.getInstructions(new AddressSet(minAddr, endAddr), true);
        }
        return exportInstructionsPageJsonInternal(iter, startAddr, offset, limit);
    }

    private static String emptyPageJson(Address startAddr) {
        StringBuilder empty = new StringBuilder(120);
        empty.append("{\"effective_address\":null,\"exact_start\":");
        empty.append(startAddr == null ? "null" : "false");
        empty.append(",\"skipped_bytes\":null,\"next_address\":null,\"instructions\":[]}");
        return empty.toString();
    }

    private static String exportInstructionsPageJsonInternal(
            InstructionIterator iter, Address startAddr, int offset, int limit) {
        if (iter == null || !iter.hasNext()) {
            return emptyPageJson(startAddr);
        }

        Instruction first = iter.next();
        Address effective = first.getAddress();
        Boolean exactStart = (startAddr == null) ? null : Boolean.valueOf(effective.equals(startAddr));
        Long skippedBytes = null;
        if (startAddr != null && effective.getAddressSpace().equals(startAddr.getAddressSpace())) {
            skippedBytes = Long.valueOf(effective.subtract(startAddr));
        }

        int safeOffset = Math.max(0, offset);
        int safeLimit = Math.max(0, limit);
        StringBuilder sb = new StringBuilder(Math.min(safeLimit, 1024) * 72 + 160);
        sb.append("{\"effective_address\":");
        appendJsonString(sb, effective.toString());
        sb.append(",\"exact_start\":");
        sb.append(exactStart == null ? "null" : exactStart.toString());
        sb.append(",\"skipped_bytes\":");
        sb.append(skippedBytes == null ? "null" : skippedBytes.toString());
        sb.append(",\"instructions\":[");

        int idx = 0;
        int collected = 0;
        String nextAddress = null;
        if (safeLimit > 0) {
            if (idx >= safeOffset) {
                appendInstructionCompactJson(sb, first, false);
                collected++;
            }
            idx++;
            while (collected < safeLimit && iter.hasNext()) {
                Instruction insn = iter.next();
                if (insn == null) {
                    continue;
                }
                if (idx >= safeOffset) {
                    if (collected > 0) {
                        sb.append(',');
                    }
                    appendInstructionCompactJson(sb, insn, false);
                    collected++;
                }
                idx++;
            }
            if (collected == safeLimit) {
                while (iter.hasNext()) {
                    Instruction nextInsn = iter.next();
                    if (nextInsn != null && nextInsn.getAddress() != null) {
                        nextAddress = nextInsn.getAddress().toString();
                        break;
                    }
                }
            }
        } else {
            if (safeOffset == 0) {
                nextAddress = effective.toString();
            } else {
                idx = 1;
                while (iter.hasNext()) {
                    Instruction nextInsn = iter.next();
                    if (nextInsn == null) {
                        continue;
                    }
                    if (idx >= safeOffset) {
                        if (nextInsn.getAddress() != null) {
                            nextAddress = nextInsn.getAddress().toString();
                        }
                        break;
                    }
                    idx++;
                }
            }
        }
        sb.append("],\"next_address\":");
        appendJsonString(sb, nextAddress);
        sb.append('}');
        return sb.toString();
    }

    /**
     * Scans instructions in {@code function.getBody()} inside the JVM for computed jumps
     * with no resolved flow targets.
     *
     * @return array where {@code [0]} is {@code "1"} if truncated by {@code maxScan} or
     *         {@code budgetMillis} (else {@code "0"}), followed by deduplicated jump addresses.
     */
    public static String[] findUnresolvedIndirectJumps(
            Program program, Function function, int maxScan, long budgetMillis) {
        List<String> out = new ArrayList<>();
        out.add("0");
        if (program == null || function == null) {
            return out.toArray(new String[0]);
        }
        Listing listing = program.getListing();
        AddressSetView body = function.getBody();
        if (listing == null || body == null || body.isEmpty()) {
            return out.toArray(new String[0]);
        }
        int safeMaxScan = Math.max(1, maxScan);
        long startNanos = System.nanoTime();
        long budgetNanos =
                (budgetMillis >= 0L)
                        ? Math.min(budgetMillis, Long.MAX_VALUE / 1_000_000L) * 1_000_000L
                        : -1L;
        Set<String> seen = new HashSet<>();
        InstructionIterator it = listing.getInstructions(body, true);
        int idx = 0;
        while (it.hasNext()) {
            if (idx >= safeMaxScan
                    || (budgetNanos >= 0L
                            && (idx & 0x3FF) == 0
                            && (System.nanoTime() - startNanos) >= budgetNanos)) {
                out.set(0, "1");
                break;
            }
            Instruction insn = it.next();
            idx++;
            if (insn == null) {
                continue;
            }
            FlowType flow = insn.getFlowType();
            if (flow == null || !flow.isJump() || !flow.isComputed()) {
                continue;
            }
            Address[] flows = insn.getFlows();
            boolean hasTarget = false;
            if (flows != null) {
                for (Address target : flows) {
                    if (target != null) {
                        hasTarget = true;
                        break;
                    }
                }
            }
            if (!hasTarget) {
                Address addr = insn.getAddress();
                if (addr != null) {
                    String addrStr = addr.toString();
                    if (!addrStr.isEmpty() && seen.add(addrStr)) {
                        out.add(addrStr);
                    }
                }
            }
        }
        return out.toArray(new String[0]);
    }

    /**
     * Basic-block CFG exporter using BasicBlockModel inside the JVM.
     * Returns compact JSON: {nodes: [{start, end, name}], edges: [{from, to, flow_type}], truncated: bool}.
     */
    public static String exportCfgJson(Program program, Function func, int maxBlocks) {
        if (program == null || func == null || maxBlocks <= 0) {
            return "{\"nodes\":[],\"edges\":[],\"truncated\":false}";
        }
        AddressSetView body = func.getBody();
        if (body == null || body.isEmpty()) {
            return "{\"nodes\":[],\"edges\":[],\"truncated\":false}";
        }

        BasicBlockModel model = new BasicBlockModel(program);
        List<CodeBlock> blocks = new ArrayList<>();
        Set<String> blockStarts = new LinkedHashSet<>();
        boolean truncated = false;

        try {
            CodeBlockIterator iter = model.getCodeBlocksContaining(body, TaskMonitor.DUMMY);
            while (iter.hasNext()) {
                CodeBlock block = iter.next();
                if (block == null) {
                    continue;
                }
                if (blocks.size() >= maxBlocks) {
                    truncated = true;
                    break;
                }
                Address start = block.getFirstStartAddress();
                if (start == null) {
                    continue;
                }
                blocks.add(block);
                blockStarts.add(start.toString());
            }
        } catch (CancelledException ignored) {
            truncated = true;
        }

        StringBuilder sb = new StringBuilder(blocks.size() * 96 + 64);
        sb.append("{\"nodes\":[");
        for (int i = 0; i < blocks.size(); i++) {
            CodeBlock block = blocks.get(i);
            if (i > 0) {
                sb.append(',');
            }
            Address start = block.getFirstStartAddress();
            Address end = block.getMaxAddress();
            sb.append("{\"start\":");
            appendJsonString(sb, start != null ? start.toString() : null);
            sb.append(",\"end\":");
            appendJsonString(sb, end != null ? end.toString() : null);
            sb.append(",\"name\":");
            appendJsonString(sb, block.getName());
            sb.append('}');
        }
        sb.append("],\"edges\":[");
        boolean firstEdge = true;
        for (CodeBlock block : blocks) {
            Address srcAddr = block.getFirstStartAddress();
            if (srcAddr == null) {
                continue;
            }
            String src = srcAddr.toString();
            try {
                CodeBlockReferenceIterator dests = block.getDestinations(TaskMonitor.DUMMY);
                while (dests.hasNext()) {
                    CodeBlockReference ref = dests.next();
                    if (ref == null) {
                        continue;
                    }
                    Address dstAddr = ref.getDestinationAddress();
                    if (dstAddr == null) {
                        continue;
                    }
                    String dst = dstAddr.toString();
                    if (!blockStarts.contains(dst)) {
                        continue;
                    }
                    if (!firstEdge) {
                        sb.append(',');
                    }
                    firstEdge = false;
                    FlowType flowType = ref.getFlowType();
                    sb.append("{\"from\":");
                    appendJsonString(sb, src);
                    sb.append(",\"to\":");
                    appendJsonString(sb, dst);
                    sb.append(",\"flow_type\":");
                    appendJsonString(sb, flowType != null ? flowType.toString() : "");
                    sb.append('}');
                }
            } catch (CancelledException ignored) {
                truncated = true;
                break;
            }
        }
        sb.append("],\"truncated\":");
        sb.append(truncated ? "true" : "false");
        sb.append('}');
        return sb.toString();
    }

    /**
     * Instruction-level CFG exporter matching control_flow_graph v2 contract
     * in a single JNI call. Stops immediately once maxInstructions is exceeded.
     */
    public static String exportInstructionCfgJson(
            Program program, Function func, int maxInstructions) {
        if (program == null || func == null || maxInstructions <= 0) {
            return "{\"exceeded\":false,\"nodes\":[],\"edges\":[],\"defined_instructions\":0,\"has_inferred_flow\":false,\"has_computed_flow\":false}";
        }
        AddressSetView body = func.getBody();
        List<Instruction> instructions = new ArrayList<>();
        if (body != null && !body.isEmpty()) {
            InstructionIterator iter = program.getListing().getInstructions(body, true);
            while (iter.hasNext()) {
                Instruction insn = iter.next();
                if (insn == null) {
                    continue;
                }
                instructions.add(insn);
                if (instructions.size() > maxInstructions) {
                    return "{\"exceeded\":true,\"defined_instructions\":" + instructions.size() + "}";
                }
            }
        }

        int count = instructions.size();
        List<String> nodes = new ArrayList<>(count);
        Set<String> nodeAddresses = new HashSet<>(Math.max(16, count * 2));
        for (Instruction insn : instructions) {
            String addrText = insn.getAddress().toString();
            nodes.add(addrText);
            nodeAddresses.add(addrText);
        }

        StringBuilder sb = new StringBuilder(count * 128 + 128);
        sb.append("{\"exceeded\":false,\"nodes\":[");
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                sb.append(',');
            }
            appendJsonString(sb, nodes.get(i));
        }
        sb.append("],\"edges\":[");

        boolean firstEdge = true;
        boolean hasComputedFlow = false;
        boolean hasInferredFlow = false;

        for (int i = 0; i < count; i++) {
            Instruction insn = instructions.get(i);
            String source = nodes.get(i);

            Address fallthrough = insn.getFallThrough();
            if (fallthrough != null) {
                String ftText = fallthrough.toString();
                if (nodeAddresses.contains(ftText)) {
                    if (!firstEdge) {
                        sb.append(',');
                    }
                    firstEdge = false;
                    sb.append("{\"from\":");
                    appendJsonString(sb, source);
                    sb.append(",\"to\":");
                    appendJsonString(sb, ftText);
                    sb.append(
                            ",\"kind\":\"fallthrough\",\"provenance\":\"instruction_fallthrough\",\"confidence\":\"high\"}");
                }
            }

            FlowType flowType = insn.getFlowType();
            if (flowType != null && flowType.isCall()) {
                continue;
            }
            boolean computed = flowType != null && flowType.isComputed();
            hasComputedFlow = hasComputedFlow || computed;

            Address[] flows = insn.getFlows();
            if (flows == null || flows.length == 0) {
                continue;
            }
            Address[] defaultFlowsArr = insn.getDefaultFlows();
            Set<String> defaultFlows;
            if (defaultFlowsArr == null || defaultFlowsArr.length == 0) {
                defaultFlows = Collections.emptySet();
            } else {
                defaultFlows = new HashSet<>(defaultFlowsArr.length * 2);
                for (Address df : defaultFlowsArr) {
                    if (df != null) {
                        defaultFlows.add(df.toString());
                    }
                }
            }

            for (Address target : flows) {
                if (target == null) {
                    continue;
                }
                String targetText = target.toString();
                if (!nodeAddresses.contains(targetText)) {
                    continue;
                }
                boolean inferred = !defaultFlows.contains(targetText);
                hasInferredFlow = hasInferredFlow || inferred;
                String kind =
                        (inferred && computed)
                                ? "computed_flow"
                                : (inferred ? "inferred_flow" : "direct_flow");
                String provenance =
                        inferred ? "ghidra_non_default_flow" : "instruction_default_flow";
                String confidence = inferred ? "inferred" : "high";

                if (!firstEdge) {
                    sb.append(',');
                }
                firstEdge = false;
                sb.append("{\"from\":");
                appendJsonString(sb, source);
                sb.append(",\"to\":");
                appendJsonString(sb, targetText);
                sb.append(",\"kind\":");
                appendJsonString(sb, kind);
                sb.append(",\"provenance\":");
                appendJsonString(sb, provenance);
                sb.append(",\"confidence\":");
                appendJsonString(sb, confidence);
                sb.append('}');
            }
        }

        sb.append("],\"defined_instructions\":");
        sb.append(count);
        sb.append(",\"has_inferred_flow\":");
        sb.append(hasInferredFlow ? "true" : "false");
        sb.append(",\"has_computed_flow\":");
        sb.append(hasComputedFlow ? "true" : "false");
        sb.append('}');
        return sb.toString();
    }

    private static String resolveSymbolOrExternal(
            SymbolTable symTab, ReferenceManager refMgr, Address addr) {
        Symbol sym = symTab.getPrimarySymbol(addr);
        if (sym != null) {
            return sym.getName();
        }
        Reference[] refs = refMgr.getReferencesFrom(addr);
        if (refs != null) {
            for (Reference ref : refs) {
                if (ref instanceof ExternalReference extRef) {
                    ExternalLocation loc = extRef.getExternalLocation();
                    if (loc != null) {
                        return loc.getLabel();
                    }
                }
            }
        }
        return null;
    }

    /**
     * Resolves best function/symbol/external-reference name for an array of
     * default-space offsets in one JNI call.
     */
    public static String[] resolveAddressNames(Program program, long[] offsets) {
        if (offsets == null) {
            return new String[0];
        }
        String[] result = new String[offsets.length];
        if (program == null || offsets.length == 0) {
            return result;
        }
        AddressFactory factory = program.getAddressFactory();
        if (factory == null) {
            return result;
        }
        AddressSpace defaultSpace = factory.getDefaultAddressSpace();
        if (defaultSpace == null) {
            return result;
        }
        FunctionManager funcMgr = program.getFunctionManager();
        SymbolTable symTab = program.getSymbolTable();
        ReferenceManager refMgr = program.getReferenceManager();

        for (int i = 0; i < offsets.length; i++) {
            Address addr;
            try {
                addr = defaultSpace.getAddress(offsets[i]);
            } catch (AddressOutOfBoundsException ignored) {
                continue;
            }
            Function fn = funcMgr.getFunctionAt(addr);
            if (fn != null) {
                result[i] = fn.getName(true);
                continue;
            }
            result[i] = resolveSymbolOrExternal(symTab, refMgr, addr);
        }
        return result;
    }

    /**
     * Resolves both symbol/external-ref names and qualified function names for
     * an array of default-space offsets in one JNI call.
     * Returned array has length offsets.length * 2:
     *   [2*i]     = symbol or external reference label (or null)
     *   [2*i + 1] = qualified function name (or null)
     */
    public static String[] resolveSymbolAndFunctionNames(Program program, long[] offsets) {
        if (offsets == null) {
            return new String[0];
        }
        String[] result = new String[offsets.length * 2];
        if (program == null || offsets.length == 0) {
            return result;
        }
        AddressFactory factory = program.getAddressFactory();
        if (factory == null) {
            return result;
        }
        AddressSpace defaultSpace = factory.getDefaultAddressSpace();
        if (defaultSpace == null) {
            return result;
        }
        FunctionManager funcMgr = program.getFunctionManager();
        SymbolTable symTab = program.getSymbolTable();
        ReferenceManager refMgr = program.getReferenceManager();

        for (int i = 0; i < offsets.length; i++) {
            Address addr;
            try {
                addr = defaultSpace.getAddress(offsets[i]);
            } catch (AddressOutOfBoundsException ignored) {
                continue;
            }
            result[i * 2] = resolveSymbolOrExternal(symTab, refMgr, addr);
            Function fn = funcMgr.getFunctionAt(addr);
            if (fn != null) {
                result[i * 2 + 1] = fn.getName(true);
            }
        }
        return result;
    }
}
