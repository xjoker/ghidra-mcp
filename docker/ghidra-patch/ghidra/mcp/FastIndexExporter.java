package ghidra.mcp;

import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.IdentityHashMap;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure read-only JVM exporter that dumps functions, symbols, and defined strings
 * to compact TSV files without crossing the JPype/JNI boundary per item.
 */
public final class FastIndexExporter {

    private static final int BUFFER_SIZE = 256 * 1024;
    private static final long CANCEL_CHECK_MASK = 4095L; // check every 4096 iterations
    private static final int BULK_SIGNATURE_SKIP_THRESHOLD = 100_000;

    private FastIndexExporter() {}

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

    public static long exportFunctions(Program program, String outputPath) throws IOException {
        return exportFunctions(program, outputPath, null);
    }

    public static long exportFunctions(
            Program program, String outputPath, AtomicBoolean cancelled) throws IOException {
        long count = 0;
        long scanned = 0;
        FunctionManager functionManager = program.getFunctionManager();
        boolean includeSignatures =
                functionManager.getFunctionCount() <= BULK_SIGNATURE_SKIP_THRESHOLD;
        FunctionIterator iterator = functionManager.getFunctions(true);
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
                if (isCancelled(cancelled, scanned++)) {
                    return -1L;
                }
                Function fn = iterator.next();
                String signature = "";
                if (includeSignatures) {
                    try {
                        String proto = fn.getPrototypeString(false, false);
                        if (proto != null) {
                            signature = proto;
                        }
                    } catch (Exception ignored) {
                        signature = "";
                    }
                }
                writeEscaped(writer, fn.getEntryPoint().toString());
                writer.write('\t');
                writeEscaped(writer, fn.getName());
                writer.write('\t');
                writer.write(fn.isExternal() ? '1' : '0');
                writer.write('\t');
                writer.write(fn.isThunk() ? '1' : '0');
                writer.write('\t');
                writeEscaped(writer, signature);
                writer.write('\n');
                count++;
            }
        }
        return count;
    }

    private static boolean isAutoGeneratedDefaultLabel(String name) {
        if (name == null || name.length() < 2) {
            return false;
        }
        return switch (name.charAt(0)) {
            case 'L' -> name.startsWith("LAB_");
            case 'D' -> name.startsWith("DAT_") || name.startsWith("DWORD_");
            case 'F' -> name.startsWith("FUN_");
            case 's' -> name.startsWith("s_");
            case 'u' -> name.startsWith("u_");
            case 'P' -> name.startsWith("PTR_");
            case 'C' -> name.startsWith("CASE_");
            case 'S' -> name.startsWith("SWITCH_");
            case 'B' -> name.startsWith("BYTE_");
            case 'W' -> name.startsWith("WORD_");
            case 'Q' -> name.startsWith("QWORD_");
            default -> false;
        };
    }

    public static long exportSymbols(Program program, String outputPath) throws IOException {
        return exportSymbols(program, outputPath, null);
    }

    public static long exportSymbols(
            Program program, String outputPath, AtomicBoolean cancelled) throws IOException {
        long count = 0;
        long scanned = 0;
        IdentityHashMap<SymbolType, String> symbolTypeCache = new IdentityHashMap<>();
        IdentityHashMap<SourceType, String> sourceTypeCache = new IdentityHashMap<>();
        SymbolIterator iterator = program.getSymbolTable().getAllSymbols(true);
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
                if (isCancelled(cancelled, scanned++)) {
                    return -1L;
                }
                Symbol symbol = iterator.next();
                SourceType source = symbol.getSource();
                String name = symbol.getName();
                if (source == SourceType.DEFAULT && isAutoGeneratedDefaultLabel(name)) {
                    continue;
                }
                SymbolType symType = symbol.getSymbolType();
                String symTypeStr =
                        symType != null
                                ? symbolTypeCache.computeIfAbsent(symType, SymbolType::toString)
                                : "";
                String sourceStr =
                        source != null
                                ? sourceTypeCache.computeIfAbsent(source, SourceType::toString)
                                : "";
                writeEscaped(writer, name);
                writer.write('\t');
                writeEscaped(writer, symbol.getAddress().toString());
                writer.write('\t');
                writeEscaped(writer, symTypeStr);
                writer.write('\t');
                writeEscaped(writer, sourceStr);
                writer.write('\t');
                writer.write(symbol.isPrimary() ? '1' : '0');
                writer.write('\n');
                count++;
            }
        }
        return count;
    }

    public static long exportStrings(Program program, String outputPath) throws IOException {
        return exportStrings(program, outputPath, null);
    }

    private static final int FAST_STRING_BUF_SIZE = 4096;
    private static final byte DT_STRING_DEFINITELY_NO = -1;
    private static final byte DT_STRING_AMBIGUOUS = 0;
    private static final byte DT_STRING_DEFINITELY_YES = 1;

    private static byte classifyStringDataType(DataType base) {
        if (base == null) {
            return DT_STRING_AMBIGUOUS;
        }
        if (base instanceof AbstractStringDataType) {
            return DT_STRING_DEFINITELY_YES;
        }
        if (base instanceof Pointer
                || base instanceof AbstractIntegerDataType
                || base instanceof AbstractFloatDataType
                || base instanceof Structure
                || base instanceof Union
                || base instanceof ghidra.program.model.data.Enum
                || base instanceof FunctionDefinition
                || base instanceof Undefined
                || base instanceof DefaultDataType) {
            return DT_STRING_DEFINITELY_NO;
        }
        return DT_STRING_AMBIGUOUS;
    }

    private static boolean isFastCStringType(String dtName) {
        if (dtName == null) {
            return false;
        }
        return "string".equals(dtName)
                || "string-utf8".equals(dtName)
                || "TerminatedCString".equals(dtName)
                || "ds".equals(dtName);
    }

    private static String tryReadFastCString(
            Memory memory, Data data, byte[] scratch, CharsetDecoder utf8Decoder) {
        int len = data.getLength();
        if (len <= 0 || len > scratch.length) {
            return null;
        }
        try {
            int n = memory.getBytes(data.getMinAddress(), scratch, 0, len);
            if (n != len) {
                return null;
            }
            int end = n;
            while (end > 0 && scratch[end - 1] == 0) {
                end--;
            }
            boolean hasNonAscii = false;
            // Reject embedded NUL or control bytes so unusual encodings fall back cleanly.
            for (int i = 0; i < end; i++) {
                int b = scratch[i] & 0xFF;
                if (b == 0 || (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7F) {
                    return null;
                }
                if (b >= 0x80) {
                    hasNonAscii = true;
                }
            }
            String decoded;
            if (!hasNonAscii) {
                decoded = new String(scratch, 0, end, StandardCharsets.US_ASCII);
            } else {
                utf8Decoder.reset();
                decoded = utf8Decoder.decode(ByteBuffer.wrap(scratch, 0, end)).toString();
            }
            StringBuilder sb = new StringBuilder(decoded.length() + 2);
            sb.append('"').append(decoded).append('"');
            return sb.toString();
        } catch (Exception ignored) {
            return null;
        }
    }

    public static long exportStrings(
            Program program, String outputPath, AtomicBoolean cancelled) throws IOException {
        long count = 0;
        long scanned = 0;
        Listing listing = program.getListing();
        Memory memory = program.getMemory();
        String langId =
                program.getLanguageID() != null
                        ? program.getLanguageID().toString().toLowerCase(Locale.ROOT)
                        : "";
        boolean isDalvik = langId.contains("dalvik") || langId.contains("dex");
        IdentityHashMap<DataType, String> dtToStringCache = new IdentityHashMap<>();
        IdentityHashMap<DataType, Byte> dtStringClassCache = new IdentityHashMap<>();
        IdentityHashMap<DataType, Boolean> dtIsFastCStringCache = new IdentityHashMap<>();
        byte[] scratch = new byte[FAST_STRING_BUF_SIZE];
        CharsetDecoder utf8Decoder =
                StandardCharsets.UTF_8
                        .newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT);

        DataIterator iterator;
        if (isDalvik || memory == null) {
            iterator = listing.getDefinedData(true);
        } else {
            // Include executable initialized blocks as well: single-RX-segment ARM/ELF
            // binaries and raw firmware blobs keep defined StringDataInstance entries in RX/RWX.
            AddressSet dataSet = new AddressSet();
            for (MemoryBlock block : memory.getBlocks()) {
                if (block != null
                        && block.isInitialized()
                        && block.getStart() != null
                        && block.getEnd() != null) {
                    dataSet.add(block.getStart(), block.getEnd());
                }
            }
            iterator =
                    dataSet.isEmpty()
                            ? listing.getDefinedData(true)
                            : listing.getDefinedData(dataSet, true);
        }
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
                if (isCancelled(cancelled, scanned++)) {
                    return -1L;
                }
                Data data = iterator.next();
                DataType dataType = data.getDataType();
                byte stringClass;
                if (dataType != null) {
                    Byte cached = dtStringClassCache.get(dataType);
                    if (cached != null) {
                        stringClass = cached.byteValue();
                    } else {
                        stringClass = classifyStringDataType(data.getBaseDataType());
                        dtStringClassCache.put(dataType, stringClass);
                    }
                } else {
                    stringClass = DT_STRING_AMBIGUOUS;
                }
                boolean isString;
                if (stringClass == DT_STRING_DEFINITELY_YES) {
                    isString = true;
                } else if (stringClass == DT_STRING_DEFINITELY_NO) {
                    isString = false;
                } else {
                    isString = data.hasStringValue();
                }
                if (isString) {
                    String dtStr =
                            dataType != null
                                    ? dtToStringCache.computeIfAbsent(dataType, DataType::toString)
                                    : "";
                    Boolean fastOk =
                            dataType != null
                                    ? dtIsFastCStringCache.computeIfAbsent(
                                            dataType, dt -> isFastCStringType(dt.getName()))
                                    : Boolean.FALSE;
                    String repr =
                            fastOk ? tryReadFastCString(memory, data, scratch, utf8Decoder) : null;
                    if (repr == null) {
                        repr = data.getDefaultValueRepresentation();
                    }
                    writeEscaped(writer, data.getAddress().toString());
                    writer.write('\t');
                    writer.write(Integer.toString(data.getLength()));
                    writer.write('\t');
                    writeEscaped(writer, dtStr);
                    writer.write('\t');
                    writeEscaped(writer, repr);
                    writer.write('\n');
                    count++;
                    continue;
                }
                // Issue #5 (Dalvik APK strings): DEX StringIDItem entries store the resolved
                // string text in the plate comment rather than as a standard string data value.
                if (isDalvik && dataType != null) {
                    String dtName = dataType.getName();
                    if (dtName != null && dtName.contains("StringIDItem")) {
                        String plate =
                                listing.getComment(CommentType.PLATE, data.getMinAddress());
                        if (plate != null && !plate.trim().isEmpty()) {
                            String dtStr =
                                    dtToStringCache.computeIfAbsent(dataType, DataType::toString);
                            writeEscaped(writer, data.getAddress().toString());
                            writer.write('\t');
                            writer.write(Integer.toString(plate.length()));
                            writer.write('\t');
                            writeEscaped(writer, dtStr);
                            writer.write('\t');
                            writeEscaped(writer, plate);
                            writer.write('\n');
                            count++;
                        }
                    }
                }
            }
        }
        return count;
    }

    public static long[] exportAll(
            Program program, String functionsPath, String symbolsPath, String stringsPath)
            throws IOException {
        return exportAll(program, functionsPath, symbolsPath, stringsPath, null);
    }

    public static long[] exportAll(
            Program program,
            String functionsPath,
            String symbolsPath,
            String stringsPath,
            AtomicBoolean cancelled)
            throws IOException {
        long fnCount = exportFunctions(program, functionsPath, cancelled);
        if (fnCount < 0L) {
            return new long[] {-1L, -1L, -1L};
        }
        long symCount = exportSymbols(program, symbolsPath, cancelled);
        if (symCount < 0L) {
            return new long[] {fnCount, -1L, -1L};
        }
        long strCount = exportStrings(program, stringsPath, cancelled);
        return new long[] {fnCount, symCount, strCount};
    }
}
