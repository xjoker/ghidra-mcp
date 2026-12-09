package ghidra.mcp;

import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure read-only JVM exporter that dumps functions, symbols, and defined strings
 * to compact TSV files without crossing the JPype/JNI boundary per item.
 */
public final class FastIndexExporter {

    private static final int BUFFER_SIZE = 256 * 1024;
    private static final long CANCEL_CHECK_MASK = 4095L; // check every 4096 iterations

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
        FunctionIterator iterator = program.getFunctionManager().getFunctions(true);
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
                try {
                    String proto = fn.getPrototypeString(false, false);
                    if (proto != null) {
                        signature = proto;
                    }
                } catch (Exception ignored) {
                    signature = "";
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

    public static long exportSymbols(Program program, String outputPath) throws IOException {
        return exportSymbols(program, outputPath, null);
    }

    public static long exportSymbols(
            Program program, String outputPath, AtomicBoolean cancelled) throws IOException {
        long count = 0;
        long scanned = 0;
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
                writeEscaped(writer, symbol.getName());
                writer.write('\t');
                writeEscaped(writer, symbol.getAddress().toString());
                writer.write('\t');
                writeEscaped(writer, symbol.getSymbolType().toString());
                writer.write('\t');
                writeEscaped(writer, symbol.getSource().toString());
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

    public static long exportStrings(
            Program program, String outputPath, AtomicBoolean cancelled) throws IOException {
        long count = 0;
        long scanned = 0;
        Listing listing = program.getListing();
        DataIterator iterator = listing.getDefinedData(true);
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
                if (isCancelled(cancelled, scanned++)) {
                    return -1L;
                }
                Data data = iterator.next();
                if (data.hasStringValue()) {
                    writeEscaped(writer, data.getAddress().toString());
                    writer.write('\t');
                    writer.write(Integer.toString(data.getLength()));
                    writer.write('\t');
                    writeEscaped(writer, data.getDataType().toString());
                    writer.write('\t');
                    writeEscaped(writer, data.getDefaultValueRepresentation());
                    writer.write('\n');
                    count++;
                    continue;
                }
                // Issue #5 (Dalvik APK strings): DEX StringIDItem entries store the resolved
                // string text in the plate comment rather than as a standard string data value.
                DataType dataType = data.getDataType();
                String dtName = dataType != null ? dataType.getName() : null;
                if (dtName != null && dtName.contains("StringIDItem")) {
                    String plate = listing.getComment(CommentType.PLATE, data.getMinAddress());
                    if (plate != null && !plate.trim().isEmpty()) {
                        writeEscaped(writer, data.getAddress().toString());
                        writer.write('\t');
                        writer.write(Integer.toString(plate.length()));
                        writer.write('\t');
                        writeEscaped(writer, dataType.toString());
                        writer.write('\t');
                        writeEscaped(writer, plate);
                        writer.write('\n');
                        count++;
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
