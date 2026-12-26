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
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
        final boolean viaThunk;

        QueueItem(Function func, Address entry, int depth, boolean viaThunk) {
            this.func = func;
            this.entry = entry;
            this.depth = depth;
            this.viaThunk = viaThunk;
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
        final boolean viaThunk;

        NodeRecord(
                String address,
                String name,
                int depth,
                boolean external,
                boolean noReturn,
                boolean inline,
                boolean thunk,
                String thunkTarget,
                boolean viaThunk) {
            this.address = address;
            this.name = name;
            this.depth = depth;
            this.external = external;
            this.noReturn = noReturn;
            this.inline = inline;
            this.thunk = thunk;
            this.thunkTarget = thunkTarget;
            this.viaThunk = viaThunk;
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

    private static NodeRecord buildNodeRecord(
            Function func, Address entry, int depth, boolean viaThunk) {
        String thunkTarget = null;
        boolean isThunk = func.isThunk();
        if (isThunk) {
            Function resolved = func.getThunkedFunction(true);
            if (resolved != null && resolved.getEntryPoint() != null) {
                thunkTarget = resolved.getEntryPoint().toString();
            }
        }
        String name = func.getName();
        if (name == null) {
            name = func.getName(true);
        }
        return new NodeRecord(
                entry.toString(),
                name == null ? "" : name,
                depth,
                func.isExternal(),
                func.hasNoReturn(),
                func.isInline(),
                isThunk,
                thunkTarget,
                viaThunk);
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

    private static final class CallerCandidate {
        final Function func;
        final Address entry;
        final boolean viaThunk;

        CallerCandidate(Function func, Address entry, boolean viaThunk) {
            this.func = func;
            this.entry = entry;
            this.viaThunk = viaThunk;
        }
    }

    private static void seedThunkAddresses(
            FunctionManager funcMgr,
            Address[] thunkAddrs,
            Set<Address> visitedCallers,
            Deque<QueueItem> callerQueue) {
        if (thunkAddrs == null) {
            return;
        }
        for (Address tAddr : thunkAddrs) {
            if (tAddr == null) {
                continue;
            }
            Function thunkFn = funcMgr.getFunctionAt(tAddr);
            if (thunkFn == null) {
                thunkFn = funcMgr.getFunctionContaining(tAddr);
            }
            if (thunkFn != null && thunkFn.getEntryPoint() != null) {
                Address tEntry = thunkFn.getEntryPoint();
                if (visitedCallers.add(tEntry)) {
                    callerQueue.add(new QueueItem(thunkFn, tEntry, 0, true));
                }
            }
        }
    }

    private static final class IncomingCallersResult {
        final List<CallerCandidate> callers;
        final boolean truncated;

        IncomingCallersResult(List<CallerCandidate> callers, boolean truncated) {
            this.callers = callers;
            this.truncated = truncated;
        }
    }

    private static IncomingCallersResult collectIncomingCallers(
            QueueItem curr,
            FunctionManager funcMgr,
            ReferenceManager refMgr,
            int maxNodes,
            TaskMonitor effMonitor) {
        Map<String, CallerCandidate> merged = new LinkedHashMap<>();
        boolean refScanTruncated = false;
        Set<Function> direct = curr.func.getCallingFunctions(effMonitor);
        if (direct != null) {
            for (Function caller : direct) {
                if (caller == null || caller.getEntryPoint() == null) {
                    continue;
                }
                Address entry = caller.getEntryPoint();
                merged.put(
                        entry.toString(),
                        new CallerCandidate(caller, entry, curr.viaThunk));
            }
        }
        if (refMgr != null) {
            ReferenceIterator refIt = refMgr.getReferencesTo(curr.entry);
            if (refIt != null) {
                int cap = Math.max(maxNodes * 4, 256);
                int seen = 0;
                while (refIt.hasNext() && seen < cap) {
                    if ((seen++ & 0x3FF) == 0 && effMonitor.isCancelled()) {
                        return new IncomingCallersResult(List.of(), false);
                    }
                    Reference ref = refIt.next();
                    if (ref == null
                            || ref.getReferenceType() == null
                            || !ref.getReferenceType().isJump()) {
                        continue;
                    }
                    Address fromAddr = ref.getFromAddress();
                    if (fromAddr == null) {
                        continue;
                    }
                    Function jumpCaller = funcMgr.getFunctionContaining(fromAddr);
                    if (jumpCaller == null) {
                        jumpCaller = funcMgr.getFunctionAt(fromAddr);
                    }
                    if (jumpCaller == null || jumpCaller.getEntryPoint() == null) {
                        continue;
                    }
                    Address jumpEntry = jumpCaller.getEntryPoint();
                    if (jumpEntry.equals(curr.entry)) {
                        continue;
                    }
                    String key = jumpEntry.toString();
                    if (!merged.containsKey(key)) {
                        merged.put(key, new CallerCandidate(jumpCaller, jumpEntry, true));
                    }
                }
                if (refIt.hasNext()) {
                    refScanTruncated = true;
                }
            }
        }
        if (merged.isEmpty()) {
            return new IncomingCallersResult(List.of(), refScanTruncated);
        }
        List<CallerCandidate> sorted = new ArrayList<>(merged.values());
        sorted.sort((a, b) -> a.entry.toString().compareTo(b.entry.toString()));
        return new IncomingCallersResult(sorted, refScanTruncated);
    }

    private static List<Function> sortByEntryAddress(Set<Function> funcs) {
        if (funcs == null || funcs.isEmpty()) {
            return List.of();
        }
        List<Function> sorted = new ArrayList<>(funcs.size());
        for (Function fn : funcs) {
            if (fn != null && fn.getEntryPoint() != null) {
                sorted.add(fn);
            }
        }
        sorted.sort((a, b) -> a.getEntryPoint().toString().compareTo(b.getEntryPoint().toString()));
        return sorted;
    }

    private static void appendNeighborListJson(StringBuilder sb, List<NodeRecord> records) {
        sb.append('[');
        for (int i = 0; i < records.size(); i++) {
            NodeRecord rec = records.get(i);
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"name\":");
            appendJsonString(sb, rec.name);
            sb.append(",\"entry_point\":");
            appendJsonString(sb, rec.address);
            sb.append(",\"depth\":");
            sb.append(rec.depth);
            if (rec.viaThunk) {
                sb.append(",\"edge_kind\":\"thunk_jump\"");
            }
            sb.append('}');
        }
        sb.append(']');
    }

    /**
     * Batch-collects callers, callees, and thunk-equivalents reachable from {@code rootAddr}
     * within {@code maxDepth} hops and {@code maxNodes} nodes per direction.
     *
     * @param program target program (read-only; never mutated)
     * @param rootAddr root function entry or containing address
     * @param maxDepth maximum BFS hop depth (must be {@code >= 0})
     * @param maxNodes maximum number of nodes per direction to return (must be {@code > 0})
     * @return compact JSON object, or {@code null} if root function is not found or cancelled
     */
    public static String collectCallGraphJson(
            Program program, Address rootAddr, int maxDepth, int maxNodes) {
        return collectCallGraphJson(
                program, rootAddr, maxDepth, maxNodes, true, true, TaskMonitor.DUMMY);
    }

    /**
     * Configurable overload of {@link #collectCallGraphJson(Program, Address, int, int)}.
     */
    public static String collectCallGraphJson(
            Program program,
            Address rootAddr,
            int maxDepth,
            int maxNodes,
            boolean includeCallers,
            boolean includeCallees) {
        return collectCallGraphJson(
                program,
                rootAddr,
                maxDepth,
                maxNodes,
                includeCallers,
                includeCallees,
                TaskMonitor.DUMMY);
    }

    /**
     * Cancellable directional BFS overload of {@link #collectCallGraphJson}.
     * <p>
     * Callers BFS only expands incoming callers and callees BFS only expands outgoing callees,
     * preventing depth-2 sibling leakage when {@code maxDepth > 1}. Returns {@code null} when
     * {@code rootAddr} does not resolve to a defined function or {@code monitor} is cancelled
     * so Python trampoline/xref fallbacks can run.
     */
    public static String collectCallGraphJson(
            Program program,
            Address rootAddr,
            int maxDepth,
            int maxNodes,
            boolean includeCallers,
            boolean includeCallees,
            TaskMonitor monitor) {
        if (program == null || rootAddr == null || maxDepth < 0 || maxNodes <= 0) {
            return null;
        }
        TaskMonitor effMonitor = (monitor != null) ? monitor : TaskMonitor.DUMMY;
        if (effMonitor.isCancelled()) {
            return null;
        }
        FunctionManager funcMgr = program.getFunctionManager();
        if (funcMgr == null) {
            return null;
        }
        Function rootFunc = funcMgr.getFunctionAt(rootAddr);
        if (rootFunc == null) {
            rootFunc = funcMgr.getFunctionContaining(rootAddr);
        }
        if (rootFunc == null || rootFunc.getEntryPoint() == null) {
            return null;
        }

        Address rootEntry = rootFunc.getEntryPoint();
        List<NodeRecord> callerRecords = new ArrayList<>();
        List<NodeRecord> calleeRecords = new ArrayList<>();
        List<NodeRecord> nodes = new ArrayList<>(Math.min(maxNodes * 2 + 1, 128));
        Set<Address> emittedNodeAddrs = new HashSet<>();
        List<EdgeRecord> edges = new ArrayList<>();
        Set<String> seenEdges = new HashSet<>();
        boolean callersTruncated = false;
        boolean calleesTruncated = false;

        NodeRecord rootRecord = buildNodeRecord(rootFunc, rootEntry, 0, false);
        nodes.add(rootRecord);
        emittedNodeAddrs.add(rootEntry);

        // 1. Directional Callers BFS: only expands incoming callers & jump/thunk equivalence roots.
        if (includeCallers && maxDepth > 0) {
            ReferenceManager refMgr = program.getReferenceManager();
            Set<Address> visitedCallers = new HashSet<>();
            Deque<QueueItem> callerQueue = new ArrayDeque<>();
            visitedCallers.add(rootEntry);
            callerQueue.add(new QueueItem(rootFunc, rootEntry, 0, false));

            seedThunkAddresses(
                    funcMgr, rootFunc.getFunctionThunkAddresses(true), visitedCallers, callerQueue);
            if (rootFunc.isThunk()) {
                Function thunked = rootFunc.getThunkedFunction(true);
                if (thunked != null && thunked.getEntryPoint() != null) {
                    Address thunkedEntry = thunked.getEntryPoint();
                    if (visitedCallers.add(thunkedEntry)) {
                        callerQueue.add(new QueueItem(thunked, thunkedEntry, 0, true));
                    }
                    seedThunkAddresses(
                            funcMgr,
                            thunked.getFunctionThunkAddresses(true),
                            visitedCallers,
                            callerQueue);
                }
            }

            while (!callerQueue.isEmpty()) {
                if (effMonitor.isCancelled()) {
                    return null;
                }
                QueueItem curr = callerQueue.poll();
                if (curr.depth >= maxDepth) {
                    continue;
                }
                String currAddr = curr.entry.toString();
                IncomingCallersResult incoming =
                        collectIncomingCallers(curr, funcMgr, refMgr, maxNodes, effMonitor);
                if (effMonitor.isCancelled()) {
                    return null;
                }
                if (incoming.truncated) {
                    callersTruncated = true;
                }
                for (CallerCandidate cand : incoming.callers) {
                    Address callerEntry = cand.entry;
                    if (visitedCallers.contains(callerEntry)) {
                        addEdgeIfNew(
                                edges,
                                seenEdges,
                                callerEntry.toString(),
                                currAddr,
                                "call",
                                curr.depth + 1);
                        continue;
                    }
                    if (callerRecords.size() >= maxNodes) {
                        callersTruncated = true;
                        break;
                    }
                    visitedCallers.add(callerEntry);
                    NodeRecord rec =
                            buildNodeRecord(
                                    cand.func, callerEntry, curr.depth + 1, cand.viaThunk);
                    callerRecords.add(rec);
                    if (emittedNodeAddrs.add(callerEntry)) {
                        nodes.add(rec);
                    }
                    callerQueue.add(
                            new QueueItem(cand.func, callerEntry, curr.depth + 1, cand.viaThunk));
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

        // 2. Directional Callees BFS: only expands outgoing getCalledFunctions(effMonitor).
        if (includeCallees && maxDepth > 0) {
            Set<Address> visitedCallees = new HashSet<>();
            Deque<QueueItem> calleeQueue = new ArrayDeque<>();
            visitedCallees.add(rootEntry);
            calleeQueue.add(new QueueItem(rootFunc, rootEntry, 0, false));

            while (!calleeQueue.isEmpty()) {
                if (effMonitor.isCancelled()) {
                    return null;
                }
                QueueItem curr = calleeQueue.poll();
                String currAddr = curr.entry.toString();
                if (curr.func.isThunk()) {
                    Function thunked = curr.func.getThunkedFunction(true);
                    if (thunked != null && thunked.getEntryPoint() != null) {
                        addEdgeIfNew(
                                edges,
                                seenEdges,
                                currAddr,
                                thunked.getEntryPoint().toString(),
                                "thunk",
                                curr.depth);
                    }
                }
                if (curr.depth >= maxDepth) {
                    continue;
                }
                List<Function> callees =
                        sortByEntryAddress(curr.func.getCalledFunctions(effMonitor));
                if (effMonitor.isCancelled()) {
                    return null;
                }
                for (Function callee : callees) {
                    Address calleeEntry = callee.getEntryPoint();
                    if (visitedCallees.contains(calleeEntry)) {
                        addEdgeIfNew(
                                edges,
                                seenEdges,
                                currAddr,
                                calleeEntry.toString(),
                                "call",
                                curr.depth + 1);
                        continue;
                    }
                    if (calleeRecords.size() >= maxNodes) {
                        calleesTruncated = true;
                        break;
                    }
                    visitedCallees.add(calleeEntry);
                    NodeRecord rec =
                            buildNodeRecord(callee, calleeEntry, curr.depth + 1, false);
                    calleeRecords.add(rec);
                    if (emittedNodeAddrs.add(calleeEntry)) {
                        nodes.add(rec);
                    }
                    calleeQueue.add(new QueueItem(callee, calleeEntry, curr.depth + 1, false));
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

        callerRecords.sort(
                (a, b) -> a.depth != b.depth ? Integer.compare(a.depth, b.depth) : a.address.compareTo(b.address));
        calleeRecords.sort(
                (a, b) -> a.depth != b.depth ? Integer.compare(a.depth, b.depth) : a.address.compareTo(b.address));
        boolean truncated = callersTruncated || calleesTruncated;

        StringBuilder sb =
                new StringBuilder(
                        nodes.size() * 160 + edges.size() * 64 + 128);
        sb.append("{\"root\":");
        appendJsonString(sb, rootEntry.toString());
        sb.append(",\"callers\":");
        appendNeighborListJson(sb, callerRecords);
        sb.append(",\"callees\":");
        appendNeighborListJson(sb, calleeRecords);
        sb.append(",\"callers_truncated\":");
        sb.append(callersTruncated ? "true" : "false");
        sb.append(",\"callees_truncated\":");
        sb.append(calleesTruncated ? "true" : "false");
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
