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
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure read-only JVM helper using only public Ghidra 12.2 APIs to batch-collect
 * bounded callers, callees, and thunk-equivalents in a single JPype/JNI call.
 */
public final class FastCallGraphHelper {

    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private FastCallGraphHelper() {}

    private static final class QueueItem {
        final Function func;
        final Address entry;
        final int depth;

        QueueItem(Function func, Address entry, int depth) {
            this.func = func;
            this.entry = entry;
            this.depth = depth;
        }
    }

    private static final class NodeRecord {
        final String address;
        final String name;
        final int depth;
        final boolean external;
        final boolean noReturn;
        final boolean inline;
        final boolean thunk;
        final String thunkTarget;

        NodeRecord(
                String address,
                String name,
                int depth,
                boolean external,
                boolean noReturn,
                boolean inline,
                boolean thunk,
                String thunkTarget) {
            this.address = address;
            this.name = name;
            this.depth = depth;
            this.external = external;
            this.noReturn = noReturn;
            this.inline = inline;
            this.thunk = thunk;
            this.thunkTarget = thunkTarget;
        }
    }

    private static final class EdgeRecord {
        final String from;
        final String to;
        final String kind;
        final int depth;

        EdgeRecord(String from, String to, String kind, int depth) {
            this.from = from;
            this.to = to;
            this.kind = kind;
            this.depth = depth;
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

    private static String emptyResultJson(String rootAddrText) {
        StringBuilder sb = new StringBuilder(96);
        sb.append("{\"root\":");
        appendJsonString(sb, rootAddrText);
        sb.append(",\"nodes\":[],\"edges\":[],\"truncated\":false}");
        return sb.toString();
    }

    private static NodeRecord buildNodeRecord(Function func, Address entry, int depth) {
        String thunkTarget = null;
        boolean isThunk = func.isThunk();
        if (isThunk) {
            Function resolved = func.getThunkedFunction(true);
            if (resolved != null && resolved.getEntryPoint() != null) {
                thunkTarget = resolved.getEntryPoint().toString();
            }
        }
        String name = func.getName(true);
        if (name == null) {
            name = func.getName();
        }
        return new NodeRecord(
                entry.toString(),
                name == null ? "" : name,
                depth,
                func.isExternal(),
                func.hasNoReturn(),
                func.isInline(),
                isThunk,
                thunkTarget);
    }

    private static void addEdgeIfNew(
            List<EdgeRecord> edges,
            Set<String> seenEdges,
            String from,
            String to,
            String kind,
            int depth) {
        String key = from + "|" + to + "|" + kind;
        if (seenEdges.add(key)) {
            edges.add(new EdgeRecord(from, to, kind, depth));
        }
    }

    /**
     * Batch-collects callers, callees, and thunk-equivalents reachable from {@code rootAddr}
     * within {@code maxDepth} hops and {@code maxNodes} total nodes.
     *
     * @param program target program (read-only; never mutated)
     * @param rootAddr root function entry or containing address
     * @param maxDepth maximum BFS hop depth (must be {@code >= 0})
     * @param maxNodes maximum number of nodes to return (must be {@code > 0})
     * @return compact JSON object {@code {root, nodes, edges, truncated}}
     */
    public static String collectCallGraphJson(
            Program program, Address rootAddr, int maxDepth, int maxNodes) {
        return collectCallGraphJson(program, rootAddr, maxDepth, maxNodes, true, true);
    }

    /**
     * Configurable overload of {@link #collectCallGraphJson(Program, Address, int, int)}.
     *
     * @param program target program (read-only; never mutated)
     * @param rootAddr root function entry or containing address
     * @param maxDepth maximum BFS hop depth (must be {@code >= 0})
     * @param maxNodes maximum number of nodes to return (must be {@code > 0})
     * @param includeCallers whether to traverse incoming callers
     * @param includeCallees whether to traverse outgoing callees
     * @return compact JSON object {@code {root, nodes, edges, truncated}}
     */
    public static String collectCallGraphJson(
            Program program,
            Address rootAddr,
            int maxDepth,
            int maxNodes,
            boolean includeCallers,
            boolean includeCallees) {
        if (program == null || rootAddr == null || maxDepth < 0 || maxNodes <= 0) {
            return emptyResultJson(rootAddr == null ? null : rootAddr.toString());
        }
        FunctionManager funcMgr = program.getFunctionManager();
        if (funcMgr == null) {
            return emptyResultJson(rootAddr.toString());
        }
        Function rootFunc = funcMgr.getFunctionAt(rootAddr);
        if (rootFunc == null) {
            rootFunc = funcMgr.getFunctionContaining(rootAddr);
        }
        if (rootFunc == null || rootFunc.getEntryPoint() == null) {
            return emptyResultJson(rootAddr.toString());
        }

        Address rootEntry = rootFunc.getEntryPoint();
        Set<Address> visited = new HashSet<>();
        Set<String> seenEdges = new HashSet<>();
        List<NodeRecord> nodes = new ArrayList<>(Math.min(maxNodes, 128));
        List<EdgeRecord> edges = new ArrayList<>();
        Deque<QueueItem> queue = new ArrayDeque<>();
        boolean truncated = false;

        visited.add(rootEntry);
        nodes.add(buildNodeRecord(rootFunc, rootEntry, 0));
        queue.add(new QueueItem(rootFunc, rootEntry, 0));

        while (!queue.isEmpty()) {
            QueueItem curr = queue.poll();
            String currAddr = curr.entry.toString();

            if (curr.func.isThunk()) {
                Function thunked = curr.func.getThunkedFunction(true);
                if (thunked != null && thunked.getEntryPoint() != null) {
                    Address targetEntry = thunked.getEntryPoint();
                    if (!visited.contains(targetEntry)) {
                        if (nodes.size() >= maxNodes) {
                            truncated = true;
                        } else {
                            visited.add(targetEntry);
                            nodes.add(buildNodeRecord(thunked, targetEntry, curr.depth));
                            queue.add(new QueueItem(thunked, targetEntry, curr.depth));
                        }
                    }
                    if (visited.contains(targetEntry)) {
                        addEdgeIfNew(
                                edges, seenEdges, currAddr, targetEntry.toString(), "thunk", curr.depth);
                    }
                }
            }

            if (curr.depth >= maxDepth) {
                continue;
            }

            if (includeCallers) {
                Set<Function> callers = curr.func.getCallingFunctions(TaskMonitor.DUMMY);
                if (callers != null) {
                    for (Function caller : callers) {
                        if (caller == null || caller.getEntryPoint() == null) {
                            continue;
                        }
                        Address callerEntry = caller.getEntryPoint();
                        if (!visited.contains(callerEntry)) {
                            if (nodes.size() >= maxNodes) {
                                truncated = true;
                                continue;
                            }
                            visited.add(callerEntry);
                            nodes.add(buildNodeRecord(caller, callerEntry, curr.depth + 1));
                            queue.add(new QueueItem(caller, callerEntry, curr.depth + 1));
                        }
                        addEdgeIfNew(
                                edges,
                                seenEdges,
                                callerEntry.toString(),
                                currAddr,
                                "call",
                                curr.depth + 1);
                    }
                }
            }

            if (includeCallees) {
                Set<Function> callees = curr.func.getCalledFunctions(TaskMonitor.DUMMY);
                if (callees != null) {
                    for (Function callee : callees) {
                        if (callee == null || callee.getEntryPoint() == null) {
                            continue;
                        }
                        Address calleeEntry = callee.getEntryPoint();
                        if (!visited.contains(calleeEntry)) {
                            if (nodes.size() >= maxNodes) {
                                truncated = true;
                                continue;
                            }
                            visited.add(calleeEntry);
                            nodes.add(buildNodeRecord(callee, calleeEntry, curr.depth + 1));
                            queue.add(new QueueItem(callee, calleeEntry, curr.depth + 1));
                        }
                        addEdgeIfNew(
                                edges,
                                seenEdges,
                                currAddr,
                                calleeEntry.toString(),
                                "call",
                                curr.depth + 1);
                    }
                }
            }
        }

        StringBuilder sb = new StringBuilder(nodes.size() * 128 + edges.size() * 64 + 64);
        sb.append("{\"root\":");
        appendJsonString(sb, rootEntry.toString());
        sb.append(",\"nodes\":[");
        for (int i = 0; i < nodes.size(); i++) {
            NodeRecord node = nodes.get(i);
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"address\":");
            appendJsonString(sb, node.address);
            sb.append(",\"name\":");
            appendJsonString(sb, node.name);
            sb.append(",\"depth\":");
            sb.append(node.depth);
            sb.append(",\"external\":");
            sb.append(node.external ? "true" : "false");
            sb.append(",\"no_return\":");
            sb.append(node.noReturn ? "true" : "false");
            sb.append(",\"inline\":");
            sb.append(node.inline ? "true" : "false");
            sb.append(",\"thunk\":");
            sb.append(node.thunk ? "true" : "false");
            sb.append(",\"thunk_target\":");
            appendJsonString(sb, node.thunkTarget);
            sb.append('}');
        }
        sb.append("],\"edges\":[");
        for (int i = 0; i < edges.size(); i++) {
            EdgeRecord edge = edges.get(i);
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"from\":");
            appendJsonString(sb, edge.from);
            sb.append(",\"to\":");
            appendJsonString(sb, edge.to);
            sb.append(",\"kind\":");
            appendJsonString(sb, edge.kind);
            sb.append(",\"depth\":");
            sb.append(edge.depth);
            sb.append('}');
        }
        sb.append("],\"truncated\":");
        sb.append(truncated ? "true" : "false");
        sb.append('}');
        return sb.toString();
    }
}
