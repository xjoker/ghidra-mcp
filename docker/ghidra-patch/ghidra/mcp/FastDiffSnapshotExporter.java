package ghidra.mcp;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure read-only single-JNI exporter that dumps per-function structural features
 * (entry, name, size, address-invariant mnemonic+flow hash, callees, callers,
 * referenced strings, and imported callees) to a compact TSV snapshot for
 * cross-program binary diffing.
 */
public final class FastDiffSnapshotExporter {

    private static final int BUFFER_SIZE = 256 * 1024;
    private static final long MAX_FUNCTIONS = 200_000L;
    private static final long CANCEL_CHECK_MASK = 2047L; // check every 2048 functions
    private static final int MAX_INSNS_PER_FN = 8192;
    private static final int MAX_CALLEES = 128;
    private static final int MAX_CALLERS = 128;
    private static final int MAX_STRINGS = 32;
    private static final int MAX_IMPORTS = 64;
    private static final int MAX_STRING_CHARS = 96;
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private FastDiffSnapshotExporter() {}

    private static boolean isCancelled(AtomicBoolean cancelled, long iteration) {
        return cancelled != null && (iteration & CANCEL_CHECK_MASK) == 0L && cancelled.get();
    }

    private static void writeEscaped(BufferedWriter writer, String raw) throws IOException {
        if (raw == null || raw.isEmpty()) {
            return;
        }
        int len = raw.length();
        int start = 0;
        for (int i = 0; i < len; i++) {
            char ch = raw.charAt(i);
            if (ch == '\\' || ch == '\t' || ch == '\n' || ch == '\r') {
                if (i > start) {
                    writer.write(raw, start, i - start);
                }
                if (ch == '\\') {
                    writer.write("\\\\");
                } else if (ch == '\t') {
                    writer.write("\\t");
                } else if (ch == '\n') {
                    writer.write("\\n");
                } else {
                    writer.write("\\r");
                }
                start = i + 1;
            }
        }
        if (start < len) {
            writer.write(raw, start, len - start);
        }
    }

    private static void writeCsv(BufferedWriter writer, Set<String> items) throws IOException {
        boolean first = true;
        for (String item : items) {
            if (!first) {
                writer.write(',');
            }
            first = false;
            writeEscaped(writer, item);
        }
    }

    private static String sanitizeCsvToken(String raw, int maxLen) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() >= 2 && trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
            trimmed = trimmed.substring(1, trimmed.length() - 1);
        } else if (trimmed.length() >= 3
                && (trimmed.startsWith("u\"") || trimmed.startsWith("U\"") || trimmed.startsWith("L\""))
                && trimmed.endsWith("\"")) {
            trimmed = trimmed.substring(2, trimmed.length() - 1);
        } else if (trimmed.length() >= 4 && trimmed.startsWith("u8\"") && trimmed.endsWith("\"")) {
            trimmed = trimmed.substring(3, trimmed.length() - 1);
        }
        if (trimmed.length() > maxLen) {
            trimmed = trimmed.substring(0, maxLen);
        }
        StringBuilder sb = new StringBuilder(trimmed.length());
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (ch == ',' || ch == '\t' || ch == '\n' || ch == '\r') {
                sb.append(' ');
            } else {
                sb.append(ch);
            }
        }
        return sb.toString().trim();
    }

    private static String flowTag(FlowType flow) {
        if (flow == null) {
            return "F";
        }
        if (flow.isTerminal()) {
            return "T";
        }
        if (flow.isCall()) {
            return flow.isComputed() ? "IC" : "C";
        }
        if (flow.isJump()) {
            if (flow.isConditional()) {
                return "CJ";
            }
            return flow.isComputed() ? "IJ" : "J";
        }
        return "F";
    }

    private static String computeMnemonicFlowHash(
            Listing listing, AddressSetView body, MessageDigest digest) {
        digest.reset();
        if (body == null || body.isEmpty()) {
            return "";
        }
        int insnCount = 0;
        InstructionIterator insns = listing.getInstructions(body, true);
        while (insns.hasNext() && insnCount < MAX_INSNS_PER_FN) {
            Instruction insn = insns.next();
            String mnemonic = insn.getMnemonicString();
            if (mnemonic != null) {
                digest.update(mnemonic.getBytes(StandardCharsets.UTF_8));
            }
            digest.update((byte) '|');
            String tag = flowTag(insn.getFlowType());
            digest.update(tag.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) '\n');
            insnCount++;
        }
        if (insnCount == 0) {
            return "";
        }
        byte[] hash = digest.digest();
        char[] hex = new char[16];
        for (int i = 0; i < 8; i++) {
            int v = hash[i] & 0xFF;
            hex[i * 2] = HEX_DIGITS[v >>> 4];
            hex[i * 2 + 1] = HEX_DIGITS[v & 0x0F];
        }
        return new String(hex);
    }

    public static long exportSnapshot(Program program, File outTsv) throws IOException {
        return exportSnapshot(program, outTsv, null);
    }

    public static long exportSnapshot(Program program, String outTsvPath) throws IOException {
        return exportSnapshot(program, new File(outTsvPath), null);
    }

    public static long exportSnapshot(
            Program program, String outTsvPath, AtomicBoolean cancelled) throws IOException {
        return exportSnapshot(program, new File(outTsvPath), cancelled);
    }

    public static long exportSnapshot(
            Program program, File outTsv, AtomicBoolean cancelled) throws IOException {
        final MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException exc) {
            throw new IOException("SHA-256 unavailable", exc);
        }

        FunctionManager funcMgr = program.getFunctionManager();
        Listing listing = program.getListing();
        ReferenceManager refMgr = program.getReferenceManager();
        FunctionIterator iterator = funcMgr.getFunctions(true);

        long exported = 0L;
        long scanned = 0L;
        Set<String> callees = new LinkedHashSet<>();
        Set<String> callers = new LinkedHashSet<>();
        Set<String> strings = new LinkedHashSet<>();
        Set<String> imports = new LinkedHashSet<>();

        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(outTsv.toPath(), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext() && exported < MAX_FUNCTIONS) {
                if (isCancelled(cancelled, scanned++)) {
                    return -1L;
                }
                Function fn = iterator.next();
                if (fn == null || fn.isExternal()) {
                    continue;
                }

                Address entry = fn.getEntryPoint();
                if (entry == null) {
                    continue;
                }
                String entryHex = entry.toString();
                String name = fn.getName();
                AddressSetView body = fn.getBody();
                long size = body != null ? body.getNumAddresses() : 0L;
                String mnemHash = computeMnemonicFlowHash(listing, body, digest);

                callees.clear();
                callers.clear();
                strings.clear();
                imports.clear();

                // Outgoing references from function body: callees, imports, strings.
                if (body != null && !body.isEmpty()) {
                    AddressIterator fromIter = refMgr.getReferenceSourceIterator(body, true);
                    while (fromIter.hasNext()) {
                        Address fromAddr = fromIter.next();
                        Reference[] refs = refMgr.getReferencesFrom(fromAddr);
                        if (refs == null) {
                            continue;
                        }
                        for (Reference ref : refs) {
                            Address toAddr = ref.getToAddress();
                            if (toAddr == null) {
                                continue;
                            }
                            RefType refType = ref.getReferenceType();
                            if (refType != null && (refType.isCall() || refType.isJump())) {
                                Function target = funcMgr.getFunctionAt(toAddr);
                                if (target != null && !entry.equals(target.getEntryPoint())) {
                                    if (target.isExternal()) {
                                        if (imports.size() < MAX_IMPORTS) {
                                            String imp = sanitizeCsvToken(target.getName(), 128);
                                            if (!imp.isEmpty()) {
                                                imports.add(imp);
                                            }
                                        }
                                    } else {
                                        if (callees.size() < MAX_CALLEES) {
                                            callees.add(target.getEntryPoint().toString());
                                        }
                                        if (target.isThunk() && imports.size() < MAX_IMPORTS) {
                                            Function thunked = target.getThunkedFunction(true);
                                            if (thunked != null && thunked.isExternal()) {
                                                String imp =
                                                        sanitizeCsvToken(thunked.getName(), 128);
                                                if (!imp.isEmpty()) {
                                                    imports.add(imp);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if (strings.size() < MAX_STRINGS) {
                                Data data = listing.getDefinedDataAt(toAddr);
                                if (data != null && data.hasStringValue()) {
                                    String val =
                                            sanitizeCsvToken(
                                                    data.getDefaultValueRepresentation(),
                                                    MAX_STRING_CHARS);
                                    if (!val.isEmpty()) {
                                        strings.add(val);
                                    }
                                }
                            }
                        }
                    }
                }

                // Incoming call/jump references to function entry: callers.
                ReferenceIterator toIter = refMgr.getReferencesTo(entry);
                while (toIter.hasNext() && callers.size() < MAX_CALLERS) {
                    Reference ref = toIter.next();
                    RefType refType = ref.getReferenceType();
                    if (refType == null || !(refType.isCall() || refType.isJump())) {
                        continue;
                    }
                    Function callerFn = funcMgr.getFunctionContaining(ref.getFromAddress());
                    if (callerFn != null
                            && !callerFn.isExternal()
                            && !entry.equals(callerFn.getEntryPoint())) {
                        callers.add(callerFn.getEntryPoint().toString());
                    }
                }

                writeEscaped(writer, entryHex);
                writer.write('\t');
                writeEscaped(writer, name);
                writer.write('\t');
                writer.write(Long.toString(size));
                writer.write('\t');
                writeEscaped(writer, mnemHash);
                writer.write('\t');
                writeCsv(writer, callees);
                writer.write('\t');
                writeCsv(writer, callers);
                writer.write('\t');
                writeCsv(writer, strings);
                writer.write('\t');
                writeCsv(writer, imports);
                writer.write('\n');
                exported++;
            }
        }
        return exported;
    }
}
