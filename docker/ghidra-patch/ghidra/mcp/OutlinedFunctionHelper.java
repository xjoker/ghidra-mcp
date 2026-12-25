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

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.task.TaskMonitor;

/**
 * Pure-JVM helper using only public Ghidra 12.2 APIs to identify and optionally
 * mark small call-free Clang-outlined leaf stubs ({@code OUTLINED_FUNCTION_*})
 * as inline functions inside a caller-managed transaction.
 */
public final class OutlinedFunctionHelper {

    public static final String OUTLINED_PREFIX = "OUTLINED_FUNCTION_";

    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private OutlinedFunctionHelper() {}

    private static final class InspectionResult {
        final int instructions;
        final boolean hasCalls;
        final boolean hasExternalJump;
        final boolean exceedsLimit;

        InspectionResult(
                int instructions, boolean hasCalls, boolean hasExternalJump, boolean exceedsLimit) {
            this.instructions = instructions;
            this.hasCalls = hasCalls;
            this.hasExternalJump = hasExternalJump;
            this.exceedsLimit = exceedsLimit;
        }

        boolean isLeafStub() {
            return instructions > 0 && !exceedsLimit && !hasCalls && !hasExternalJump;
        }
    }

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

    private static boolean isOutlinedName(String name) {
        return name != null && name.startsWith(OUTLINED_PREFIX);
    }

    private static InspectionResult inspectFunctionBody(
            Function func, Listing listing, int maxInstructions) {
        AddressSetView body = func.getBody();
        if (body == null || body.isEmpty()) {
            return new InspectionResult(0, false, false, false);
        }
        int count = 0;
        boolean hasCalls = false;
        boolean hasExternalJump = false;
        InstructionIterator iter = listing.getInstructions(body, true);
        while (iter.hasNext()) {
            Instruction insn = iter.next();
            if (insn == null) {
                continue;
            }
            count++;
            FlowType flow = insn.getFlowType();
            if (flow != null) {
                if (flow.isCall()) {
                    hasCalls = true;
                }
                if (flow.isJump()) {
                    if (flow.isComputed()) {
                        hasExternalJump = true;
                    } else {
                        Address[] targets = insn.getFlows();
                        if (targets == null || targets.length == 0) {
                            hasExternalJump = true;
                        } else {
                            for (Address target : targets) {
                                if (target == null || !body.contains(target)) {
                                    hasExternalJump = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if (count > maxInstructions) {
                return new InspectionResult(count, hasCalls, hasExternalJump, true);
            }
        }
        return new InspectionResult(count, hasCalls, hasExternalJump, false);
    }

    /**
     * Marks small call-free Clang-outlined leaf stubs ({@code OUTLINED_FUNCTION_*})
     * with {@code instructionCount <= maxInstructions} as inline via
     * {@link Function#setInline(boolean)}.
     * <p>
     * Already-inline, external, and thunk functions are skipped cleanly.
     *
     * @param program target program (caller must hold an open transaction)
     * @param maxInstructions maximum instruction count inclusive (must be {@code > 0})
     * @return number of functions newly marked inline
     */
    public static int markOutlinedLeafFunctions(Program program, int maxInstructions) {
        return markOutlinedLeafFunctions(program, maxInstructions, TaskMonitor.DUMMY);
    }

    /**
     * Cancellable overload of {@link #markOutlinedLeafFunctions(Program, int)}.
     *
     * @param program target program (caller must hold an open transaction)
     * @param maxInstructions maximum instruction count inclusive (must be {@code > 0})
     * @param monitor optional task monitor for cancellation
     * @return number of functions newly marked inline
     */
    public static int markOutlinedLeafFunctions(
            Program program, int maxInstructions, TaskMonitor monitor) {
        if (program == null || maxInstructions <= 0) {
            return 0;
        }
        FunctionManager funcMgr = program.getFunctionManager();
        Listing listing = program.getListing();
        if (funcMgr == null || listing == null) {
            return 0;
        }

        int marked = 0;
        int seen = 0;
        FunctionIterator funcs = funcMgr.getFunctions(true);
        while (funcs.hasNext()) {
            if ((seen++ & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
                break;
            }
            Function func = funcs.next();
            if (func == null || func.isExternal() || func.isThunk() || func.isInline()) {
                continue;
            }
            if (!isOutlinedName(func.getName())) {
                continue;
            }
            InspectionResult info = inspectFunctionBody(func, listing, maxInstructions);
            if (info.isLeafStub()) {
                func.setInline(true);
                marked++;
            }
        }
        return marked;
    }

    /**
     * Read-only summary of Clang-outlined functions ({@code OUTLINED_FUNCTION_*})
     * in {@code program}. Does not mutate the program.
     *
     * @param program target program (read-only; never mutated)
     * @param maxInstructions instruction threshold for leaf stub classification ({@code > 0})
     * @param maxResults maximum number of entries in {@code functions} ({@code > 0})
     * @return compact JSON summary object
     */
    public static String summarizeOutlinedFunctions(
            Program program, int maxInstructions, int maxResults) {
        if (program == null || maxInstructions <= 0 || maxResults <= 0) {
            return "{\"total_outlined\":0,\"leaf_candidates\":0,\"already_inline\":0,\"max_instructions\":"
                    + maxInstructions
                    + ",\"truncated\":false,\"functions\":[]}";
        }
        FunctionManager funcMgr = program.getFunctionManager();
        Listing listing = program.getListing();
        if (funcMgr == null || listing == null) {
            return "{\"total_outlined\":0,\"leaf_candidates\":0,\"already_inline\":0,\"max_instructions\":"
                    + maxInstructions
                    + ",\"truncated\":false,\"functions\":[]}";
        }

        int totalOutlined = 0;
        int leafCandidates = 0;
        int alreadyInline = 0;
        int emitted = 0;
        boolean truncated = false;

        StringBuilder items = new StringBuilder(Math.min(maxResults, 128) * 96);
        FunctionIterator funcs = funcMgr.getFunctions(true);
        while (funcs.hasNext()) {
            Function func = funcs.next();
            if (func == null || !isOutlinedName(func.getName())) {
                continue;
            }
            totalOutlined++;
            boolean isInline = func.isInline();
            if (isInline) {
                alreadyInline++;
            }
            InspectionResult info = inspectFunctionBody(func, listing, maxInstructions);
            boolean isLeaf = !func.isExternal() && !func.isThunk() && info.isLeafStub();
            if (isLeaf && !isInline) {
                leafCandidates++;
            }
            if (emitted < maxResults) {
                if (emitted > 0) {
                    items.append(',');
                }
                Address entry = func.getEntryPoint();
                items.append("{\"address\":");
                appendJsonString(items, entry == null ? null : entry.toString());
                items.append(",\"name\":");
                appendJsonString(items, func.getName());
                items.append(",\"instructions\":");
                items.append(info.instructions);
                items.append(",\"exceeds_limit\":");
                items.append(info.exceedsLimit ? "true" : "false");
                items.append(",\"inline\":");
                items.append(isInline ? "true" : "false");
                items.append(",\"is_leaf\":");
                items.append(isLeaf ? "true" : "false");
                items.append(",\"has_calls\":");
                items.append(info.hasCalls ? "true" : "false");
                items.append('}');
                emitted++;
            } else {
                truncated = true;
            }
        }

        StringBuilder sb = new StringBuilder(items.length() + 128);
        sb.append("{\"total_outlined\":");
        sb.append(totalOutlined);
        sb.append(",\"leaf_candidates\":");
        sb.append(leafCandidates);
        sb.append(",\"already_inline\":");
        sb.append(alreadyInline);
        sb.append(",\"max_instructions\":");
        sb.append(maxInstructions);
        sb.append(",\"truncated\":");
        sb.append(truncated ? "true" : "false");
        sb.append(",\"functions\":[");
        sb.append(items);
        sb.append("]}");
        return sb.toString();
    }
}
