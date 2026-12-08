package ghidra.mcp;

import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Pure read-only JVM exporter that dumps functions, symbols, and defined strings
 * to compact TSV files without crossing the JPype/JNI boundary per item.
 */
public final class FastIndexExporter {

    private static final int BUFFER_SIZE = 256 * 1024;

    private FastIndexExporter() {}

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
        long count = 0;
        FunctionIterator iterator = program.getFunctionManager().getFunctions(true);
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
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
        long count = 0;
        SymbolIterator iterator = program.getSymbolTable().getAllSymbols(true);
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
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
        long count = 0;
        DataIterator iterator = program.getListing().getDefinedData(true);
        try (BufferedWriter writer =
                new BufferedWriter(
                        Files.newBufferedWriter(Path.of(outputPath), StandardCharsets.UTF_8),
                        BUFFER_SIZE)) {
            while (iterator.hasNext()) {
                Data data = iterator.next();
                if (!data.hasStringValue()) {
                    continue;
                }
                writeEscaped(writer, data.getAddress().toString());
                writer.write('\t');
                writer.write(Integer.toString(data.getLength()));
                writer.write('\t');
                writeEscaped(writer, data.getDataType().toString());
                writer.write('\t');
                writeEscaped(writer, data.getDefaultValueRepresentation());
                writer.write('\n');
                count++;
            }
        }
        return count;
    }

    public static long[] exportAll(
            Program program, String functionsPath, String symbolsPath, String stringsPath)
            throws IOException {
        long fnCount = exportFunctions(program, functionsPath);
        long symCount = exportSymbols(program, symbolsPath);
        long strCount = exportStrings(program, stringsPath);
        return new long[] {fnCount, symCount, strCount};
    }
}
