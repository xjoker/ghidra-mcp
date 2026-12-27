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
package ghidra.app.util.demangler.swift;

import java.io.*;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

import org.apache.commons.lang3.StringUtils;

import ghidra.framework.Application;
import ghidra.framework.OperatingSystem;

/**
 * A class used to launch the Swift native demangler.
 * <p>
 * The Swift native demangler binary comes in 2 forms, and can thus be invoked in 2 ways:
 * <ul>
 *   <li>{@code ./swift demangle args}</li>
 *   <li>{@code ./swift-demangle args}</li>
 * </ul>
 * 
 * The latter is how it is done in the Windows version of Swift.  We will refer to this version
 * as the "standalone demangler binary".
 * <p>
 * ghidra-mcp patch: upstream starts one demangler process per symbol. A caller that knows the
 * program's symbols ahead of time demangles them in one process and hands the raw
 * {@code --compact --expand} output to {@link #preload(Map)}; {@link #demangle(String)} consumes
 * a preloaded entry once and falls back to the upstream per-symbol process otherwise.
 */
public class SwiftNativeDemangler {

	private static final Map<String, String> PRELOADED = new ConcurrentHashMap<>();
	private static final ConcurrentHashMap<String, AtomicInteger> PRELOADED_REFS =
		new ConcurrentHashMap<>();
	private static final AtomicLong PRELOADED_HITS = new AtomicLong();
	private static final AtomicLong PROCESS_CALLS = new AtomicLong();

	private String nativeDemanglerPath;
	private boolean standaloneDemanglerBinary;

	/**
	 * Adds native demangler output, keyed by mangled name, for later {@link #demangle(String)}
	 * calls. Each value is exactly what {@code swift-demangle --compact --expand -- <name>}
	 * prints for its key. Reference-counted so concurrent analyses sharing symbols do not evict
	 * entries while another analysis is still running.
	 *
	 * @param outputs mangled name to raw demangler output
	 */
	public static void preload(Map<String, String> outputs) {
		for (Map.Entry<String, String> entry : outputs.entrySet()) {
			String key = entry.getKey();
			String value = entry.getValue();
			PRELOADED_REFS.compute(key, (k, count) -> {
				PRELOADED.put(k, value);
				if (count == null) {
					return new AtomicInteger(1);
				}
				count.incrementAndGet();
				return count;
			});
		}
	}

	/**
	 * Decrements reference counts for the given preloaded entries and removes an entry once its
	 * count reaches zero.
	 *
	 * @param mangledNames the names to release
	 */
	public static void forget(Collection<String> mangledNames) {
		for (String key : mangledNames) {
			PRELOADED_REFS.compute(key, (k, count) -> {
				if (count == null || count.decrementAndGet() <= 0) {
					PRELOADED.remove(k);
					return null;
				}
				return count;
			});
		}
	}

	/**
	 * @return {preloaded entries used, native demangler processes started} since JVM start
	 */
	public static long[] stats() {
		return new long[] { PRELOADED_HITS.get(), PROCESS_CALLS.get() };
	}

	/**
	 * The output of the native Swift demangler
	 * 
	 * @param demangled The demangled string
	 * @param tree The lines of the demangled expanded tree
	 */
	public record SwiftNativeDemangledOutput(String demangled, List<String> tree) {
		@Override
		public String toString() {
			return "%s\n%s".formatted(demangled != null ? demangled : "<NULL>",
				tree.stream().collect(Collectors.joining("\n")));
		}
	}

	/**
	 * Creates a new {@link SwiftNativeDemangler}
	 * 
	 * @throws IOException if there was a problem finding or running the Swift native demangler
	 */
	public SwiftNativeDemangler() throws IOException {
		List<String> demanglerPaths = new ArrayList<>();
		String envVar = System.getenv("GHIDRA_SWIFT_DEMANGLER");
		if (StringUtils.isNotBlank(envVar)) {
			demanglerPaths.add(envVar);
		}
		if (OperatingSystem.CURRENT_OPERATING_SYSTEM != OperatingSystem.WINDOWS) {
			demanglerPaths.add("/usr/bin/swift-demangle");
			demanglerPaths.add("/usr/bin/swift");
		}
		IOException ioe = null;
		for (String path : demanglerPaths) {
			try {
				Process p = new ProcessBuilder(List.of(path, "--version")).start();
				int exitCode = p.waitFor();
				if (exitCode == 0) {
					ioe = null;
					nativeDemanglerPath = path;
					standaloneDemanglerBinary = new File(path).getName().contains("-demangle");
					return;
				}
				ioe = new IOException("Native Swift demangler exited with code: " + exitCode);
			}
			catch (IOException e) {
				ioe = e;
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				ioe = new IOException(e);
				break;
			}
		}
		if (ioe == null) {
			ioe = new IOException("Native Swift demangler not found.");
		}
		throw ioe;
	}

	/**
	 * Uses the Swift executable to demangle the given mangled string
	 * 
	 * @param mangled The mangled string to demangle
	 * @return The {@link SwiftNativeDemangledOutput}
	 * @throws IOException If there was an IO-related issue
	 * @see SwiftDemangledTree
	 */
	public SwiftNativeDemangledOutput demangle(String mangled) throws IOException {
		List<String> demanglerArgs = new ArrayList<>();
		demanglerArgs.add("--compact"); // Compact mode (only emit the demangled names)
		demanglerArgs.add("--expand");  // Expand mode (show node structure of the demangling)
		String preloaded = PRELOADED.get(mangled);
		if (preloaded != null) {
			PRELOADED_HITS.incrementAndGet();
		}
		else {
			PROCESS_CALLS.incrementAndGet();
		}
		try (BufferedReader reader = preloaded != null
				? new BufferedReader(new StringReader(preloaded))
				: demangle(mangled, demanglerArgs)) {
			String demangled = null;
			List<String> treeLines = new ArrayList<>();
			String rawLine = reader.readLine();
			if (rawLine == null) {
				throw new IOException("Unexpected empty output from Swift demangler");
			}
			String line = rawLine.trim();
			if (!line.startsWith("Demangling for")) {
				throw new IOException("Unexpected output: " + line);
			}
			while ((line = reader.readLine()) != null) {
				if (line.startsWith("<<NULL>>")) { // Not a demangleable string
					break;
				}
				if (line.isBlank()) {
					continue;
				}
				if (treeLines.isEmpty() && !line.trim().startsWith("kind")) {
					// This case is mainly for when the mangled string has newline characters in it,
					// which are printed in the first "Demangling for..." line. We want to skip
					// those and get to the tree.
					continue;
				}
				if (!treeLines.isEmpty() && !line.startsWith(" ")) {
					// This case should grab the last line after the tree, which is the full 
					// demangled string
					demangled = line;
					break;
				}
				treeLines.add(line);
			}
			return new SwiftNativeDemangledOutput(demangled, treeLines);
		}
	}

	/**
	 * Runs the Swift demangler to demangled the given mangled string with the given demangle 
	 * options
	 * 
	 * @param mangled The mangled string to demangle
	 * @param options Additional demangle options
	 * @return A {@link BufferedReader} used to read the output of the executed command
	 * @throws IOException If there was an IO-related issue
	 */
	private BufferedReader demangle(String mangled, List<String> options) throws IOException {
		List<String> command = new ArrayList<>();
		command.add(nativeDemanglerPath);
		if (!standaloneDemanglerBinary) {
			command.add("demangle");
		}
		command.addAll(options);
		command.add("--"); // indicate end of flags
		command.add(mangled);
		File dir = Application.getInstallationDirectory().getFile(false);
		Process p = new ProcessBuilder(command).redirectErrorStream(true).directory(dir).start();
		return new BufferedReader(new InputStreamReader(p.getInputStream()));
	}
}
