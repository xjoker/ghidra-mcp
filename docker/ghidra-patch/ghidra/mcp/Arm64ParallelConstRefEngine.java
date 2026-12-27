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

import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/**
 * Multi-threaded ARM64 constant/data cross-reference scanner operating lock-free on a
 * read-only {@code .mcp_mem.bin} mmap mirror and emitting a compact bidirectional CSR
 * {@code GMCPXRF1} binary cache ({@code .mcp_xrefs.bin}).
 */
public final class Arm64ParallelConstRefEngine {

	public static final byte[] MAGIC = "GMCPXRF1".getBytes(StandardCharsets.US_ASCII);
	public static final int VERSION = 1;
	public static final int HEADER_SIZE = 128;

	public static final int FLAG_AARCH64_COMPLETE = 1 << 0;
	public static final int FLAG_HAS_INDIRECT_SLOTS = 1 << 1;
	public static final int FLAG_HAS_INDEXED_WRITES = 1 << 2;

	public static final byte KIND_DATA = 1;
	public static final byte KIND_READ = 2;
	public static final byte KIND_WRITE = 3;
	public static final byte KIND_CALL = 4;

	private static final long ADDR_MASK = 0x00FFFFFFFFFFFFFFL;
	private static final long PAC_ADDR_MASK = 0x0000FFFFFFFFFFFFL;
	private static final int WARMUP_INSNS = 64;
	private static final long SEMANTIC_CHUNK_BYTES = 256L * 1024L;
	private static final int READ_BUF_BYTES = 256 * 1024;
	private static final int PTR_SLOT_PAGE_SHIFT = 16; // 64 KiB bulk pointer-slot pages
	private static final int PTR_SLOT_PAGE_BYTES = 1 << PTR_SLOT_PAGE_SHIFT;
	private static final long PTR_SLOT_PAGE_MASK = ~((long) PTR_SLOT_PAGE_BYTES - 1L);
	private static final int PTR_SLOT_CACHE_SLOTS = 16;
	private static final int PTR_SLOT_CACHE_MASK = PTR_SLOT_CACHE_SLOTS - 1;

	private static final byte REG_INVALID = 0;
	private static final byte REG_PAGE = 1;
	private static final byte REG_ADDR = 2;
	private static final byte REG_CONST = 3;

	private static final Set<String> POINTER_SLOT_BLOCKS = Set.of(
		// Mach-O pointer-slot sections
		"__got",
		"__auth_got",
		"__objc_selrefs",
		"__objc_classrefs",
		"__objc_superrefs",
		"__objc_msgrefs",
		"__cfstring",
		"__la_symbol_ptr",
		"__nl_symbol_ptr",
		"__auth_ptr",
		// ELF pointer-slot sections (Linux / Android .so)
		".got",
		".got.plt",
		".plt.got",
		".data.rel.ro",
		// PE pointer-slot sections (Windows ARM64)
		".idata",
		".rdata"
	);

	private static final Pattern BLOCK_OBJ_PATTERN = Pattern.compile("\\{([^}]+)\\}");
	private static final Pattern START_FIELD_PATTERN =
		Pattern.compile("\"start\"\\s*:\\s*\"([^\"]+)\"");
	private static final Pattern SIZE_FIELD_PATTERN = Pattern.compile("\"size\"\\s*:\\s*(\\d+)");
	private static final Pattern OFFSET_FIELD_PATTERN =
		Pattern.compile("\"file_offset\"\\s*:\\s*(\\d+)");
	private static final Pattern SPACE_FIELD_PATTERN =
		Pattern.compile("\"space_name\"\\s*:\\s*\"([^\"]+)\"");

	private Arm64ParallelConstRefEngine() {
	}

	private static final class MirrorBlock {
		final long start;
		final long size;
		final long fileOffset;
		final boolean executable;
		final boolean pointerSlot;

		MirrorBlock(long start, long size, long fileOffset, boolean executable, boolean pointerSlot) {
			this.start = start;
			this.size = size;
			this.fileOffset = fileOffset;
			this.executable = executable;
			this.pointerSlot = pointerSlot;
		}
	}

	private static final class ScanSlice {
		final MirrorBlock block;
		final long startOffsetInBlock;
		final long endOffsetInBlock;

		ScanSlice(MirrorBlock block, long startOffsetInBlock, long endOffsetInBlock) {
			this.block = block;
			this.startOffsetInBlock = startOffsetInBlock;
			this.endOffsetInBlock = endOffsetInBlock;
		}
	}

	private static final class EdgeChunk {
		long[] froms = new long[1024];
		long[] tos = new long[1024];
		byte[] kinds = new byte[1024];
		int size = 0;
		boolean hasIndirectSlots = false;
		boolean hasIndexedWrites = false;
		boolean incomplete = false;
		long[] uncertainFroms = new long[0];
		long[] uncertainStarts = new long[0];
		long[] uncertainEnds = new long[0];
		int uncertainSize = 0;

		void add(long from, long to, byte kind) {
			if (size == froms.length) {
				int nextCap = froms.length * 2;
				froms = Arrays.copyOf(froms, nextCap);
				tos = Arrays.copyOf(tos, nextCap);
				kinds = Arrays.copyOf(kinds, nextCap);
			}
			froms[size] = from & ADDR_MASK;
			tos[size] = to & ADDR_MASK;
			kinds[size] = kind;
			size++;
		}

		void addUncertainWriteSpan(long from, long spanStart, long spanEnd) {
			long lo = spanStart & ADDR_MASK;
			long hi = normalizeUncertainSpanEnd(spanStart, spanEnd);
			if (Long.compareUnsigned(hi, lo) <= 0) {
				return;
			}
			long maskedFrom = from & ADDR_MASK;
			if (uncertainSize > 0) {
				int last = uncertainSize - 1;
				if (Long.compareUnsigned(lo, uncertainEnds[last]) <= 0
					&& Long.compareUnsigned(hi, uncertainStarts[last]) >= 0) {
					if (Long.compareUnsigned(lo, uncertainStarts[last]) < 0) {
						uncertainStarts[last] = lo;
					}
					if (Long.compareUnsigned(hi, uncertainEnds[last]) > 0) {
						uncertainEnds[last] = hi;
					}
					if (Long.compareUnsigned(maskedFrom, uncertainFroms[last]) < 0) {
						uncertainFroms[last] = maskedFrom;
					}
					return;
				}
			}
			if (uncertainSize == uncertainFroms.length && uncertainSize >= 64) {
				uncertainSize = coalesceUncertainSpans(
					uncertainFroms, uncertainStarts, uncertainEnds, uncertainSize
				);
			}
			if (uncertainSize == uncertainFroms.length) {
				int nextCap = Math.max(8, uncertainFroms.length * 2);
				uncertainFroms = Arrays.copyOf(uncertainFroms, nextCap);
				uncertainStarts = Arrays.copyOf(uncertainStarts, nextCap);
				uncertainEnds = Arrays.copyOf(uncertainEnds, nextCap);
			}
			uncertainFroms[uncertainSize] = maskedFrom;
			uncertainStarts[uncertainSize] = lo;
			uncertainEnds[uncertainSize] = hi;
			uncertainSize++;
		}
	}

	private static final class PointerSlotReader {
		private final FileChannel channel;
		private final long fileSize;
		private final long[] pageOffsets = new long[PTR_SLOT_CACHE_SLOTS];
		private final int[] pageLengths = new int[PTR_SLOT_CACHE_SLOTS];
		private final ByteBuffer[] pages = new ByteBuffer[PTR_SLOT_CACHE_SLOTS];
		private final ByteBuffer fallbackBuf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);

		PointerSlotReader(FileChannel channel, long fileSize) {
			this.channel = channel;
			this.fileSize = fileSize;
			Arrays.fill(pageOffsets, -1L);
		}

		long readLongLE(long filePos) throws IOException {
			long pageOff = filePos & PTR_SLOT_PAGE_MASK;
			int offsetInPage = (int) (filePos - pageOff);
			if (offsetInPage + 8 <= PTR_SLOT_PAGE_BYTES) {
				int slot = (int) ((pageOff >>> PTR_SLOT_PAGE_SHIFT) & PTR_SLOT_CACHE_MASK);
				ByteBuffer page = ensurePage(slot, pageOff);
				if (offsetInPage + 8 > pageLengths[slot]) {
					return 0L;
				}
				return page.getLong(offsetInPage);
			}
			// Rare unaligned 8-byte slot straddling a 64 KiB page boundary.
			fallbackBuf.clear();
			int got = readFullyAt(channel, fallbackBuf, filePos);
			if (got != 8) {
				return 0L;
			}
			fallbackBuf.flip();
			return fallbackBuf.getLong();
		}

		private ByteBuffer ensurePage(int slot, long pageOff) throws IOException {
			ByteBuffer page = pages[slot];
			if (page != null && pageOffsets[slot] == pageOff) {
				return page;
			}
			if (page == null) {
				page = ByteBuffer.allocate(PTR_SLOT_PAGE_BYTES).order(ByteOrder.LITTLE_ENDIAN);
				pages[slot] = page;
			}
			pageOffsets[slot] = -1L;
			pageLengths[slot] = 0;
			int toRead = (int) Math.min(PTR_SLOT_PAGE_BYTES, fileSize - pageOff);
			page.clear();
			page.limit(toRead);
			int got = readFullyAt(channel, page, pageOff);
			pageOffsets[slot] = pageOff;
			pageLengths[slot] = got;
			return page;
		}
	}

	private static final class CsrTable {
		final long[] keys;
		final int[] rowptr;
		final long[] edges;

		CsrTable(long[] keys, int[] rowptr, long[] edges) {
			this.keys = keys;
			this.rowptr = rowptr;
			this.edges = edges;
		}
	}

	/**
	 * Scans executable blocks in {@code mirrorBinPath} using fixed thread-count-invariant
	 * semantic chunks and atomically writes a bidirectional {@code GMCPXRF1} CSR xref cache
	 * to {@code outputXrefsPath}. Never overwrites an existing cache if cancelled or aborted.
	 *
	 * @param program target program (used for block metadata and function entry boundaries)
	 * @param mirrorBinPath path to {@code .mcp_mem.bin}
	 * @param mirrorMetaJsonPath path to {@code .mcp_mem.meta.json}
	 * @param outputXrefsPath destination path for {@code .mcp_xrefs.bin}
	 * @param threads worker thread count ({@code <= 0} adapts to {@code availableProcessors()})
	 * @param monitor optional cancellation monitor
	 * @return two-element array {@code [uniqueTargets, totalEdges]} (or {@code [0, 0]} if cancelled)
	 * @throws Exception on I/O, parsing, or worker execution error
	 */
	public static long[] buildXrefCache(
		Program program,
		String mirrorBinPath,
		String mirrorMetaJsonPath,
		String outputXrefsPath,
		int threads,
		TaskMonitor monitor
	) throws Exception {
		if (monitor != null && monitor.isCancelled()) {
			return new long[] { 0L, 0L };
		}
		int availProcs = Math.max(1, Runtime.getRuntime().availableProcessors());
		int workerCount = (threads <= 0) ? availProcs : Math.max(1, Math.min(threads, availProcs));
		Path binPath = Path.of(mirrorBinPath);
		Path metaPath = Path.of(mirrorMetaJsonPath);
		Path outPath = Path.of(outputXrefsPath);

		if (!Files.isRegularFile(binPath)) {
			throw new FileNotFoundException("Memory mirror binary not found: " + mirrorBinPath);
		}
		if (!Files.isRegularFile(metaPath)) {
			throw new FileNotFoundException("Memory mirror meta JSON not found: " + mirrorMetaJsonPath);
		}

		List<MirrorBlock> allBlocks = loadMirrorBlocks(program, metaPath);
		long[] funcEntries = collectSortedFunctionEntries(program, monitor);
		if (monitor != null && monitor.isCancelled()) {
			return new long[] { 0L, 0L };
		}

		// Build sorted arrays for O(log B) block containment and pointer-slot lookup.
		allBlocks.sort((a, b) -> Long.compareUnsigned(a.start, b.start));
		long[] blockStarts = new long[allBlocks.size()];
		long[] blockEnds = new long[allBlocks.size()];
		long[] blockFileOffsets = new long[allBlocks.size()];
		boolean[] blockIsPtrSlot = new boolean[allBlocks.size()];
		List<MirrorBlock> execBlocks = new ArrayList<>();

		for (int i = 0; i < allBlocks.size(); i++) {
			MirrorBlock blk = allBlocks.get(i);
			blockStarts[i] = blk.start;
			blockEnds[i] = blk.start + blk.size;
			blockFileOffsets[i] = blk.fileOffset;
			blockIsPtrSlot[i] = blk.pointerSlot;
			if (blk.executable && blk.size >= 4) {
				execBlocks.add(blk);
			}
		}

		List<ScanSlice> slices = buildSlices(execBlocks);
		List<EdgeChunk> chunks = new ArrayList<>();
		boolean hasIndirectSlots = false;
		boolean hasIndexedWrites = false;
		boolean anyIncomplete = false;

		if (!slices.isEmpty()) {
			try (FileChannel channel = FileChannel.open(binPath, StandardOpenOption.READ)) {
				long fileSize = channel.size();
				if (workerCount == 1 || slices.size() == 1) {
					ByteBuffer readBuf =
						ByteBuffer.allocate(READ_BUF_BYTES).order(ByteOrder.LITTLE_ENDIAN);
					PointerSlotReader ptrSlotReader = new PointerSlotReader(channel, fileSize);
					for (ScanSlice slice : slices) {
						if (monitor != null && monitor.isCancelled()) {
							return new long[] { 0L, 0L };
						}
						EdgeChunk chunk = scanSlice(
							channel,
							fileSize,
							slice,
							readBuf,
							ptrSlotReader,
							funcEntries,
							blockStarts,
							blockEnds,
							blockFileOffsets,
							blockIsPtrSlot,
							monitor
						);
						if (monitor != null && monitor.isCancelled()) {
							return new long[] { 0L, 0L };
						}
						if (chunk.hasIndirectSlots) {
							hasIndirectSlots = true;
						}
						if (chunk.hasIndexedWrites) {
							hasIndexedWrites = true;
						}
						if (chunk.incomplete) {
							anyIncomplete = true;
						}
						if (chunk.size > 0 || chunk.uncertainSize > 0) {
							chunks.add(chunk);
						}
					}
				}
				else {
					int actualWorkers = Math.min(workerCount, slices.size());
					ExecutorService pool = Executors.newFixedThreadPool(actualWorkers);
					AtomicInteger nextSlice = new AtomicInteger(0);
					try {
						List<Future<List<EdgeChunk>>> futures = new ArrayList<>(actualWorkers);
						for (int w = 0; w < actualWorkers; w++) {
							Callable<List<EdgeChunk>> task = () -> {
								ByteBuffer readBuf =
									ByteBuffer.allocate(READ_BUF_BYTES).order(ByteOrder.LITTLE_ENDIAN);
								PointerSlotReader ptrSlotReader = new PointerSlotReader(channel, fileSize);
								List<EdgeChunk> workerChunks = new ArrayList<>();
								while (true) {
									if (monitor != null && monitor.isCancelled()) {
										break;
									}
									int idx = nextSlice.getAndIncrement();
									if (idx >= slices.size()) {
										break;
									}
									EdgeChunk chunk = scanSlice(
										channel,
										fileSize,
										slices.get(idx),
										readBuf,
										ptrSlotReader,
										funcEntries,
										blockStarts,
										blockEnds,
										blockFileOffsets,
										blockIsPtrSlot,
										monitor
									);
									if (chunk.hasIndirectSlots
										|| chunk.hasIndexedWrites
										|| chunk.incomplete
										|| chunk.size > 0
										|| chunk.uncertainSize > 0) {
										workerChunks.add(chunk);
									}
								}
								return workerChunks;
							};
							futures.add(pool.submit(task));
						}
						for (Future<List<EdgeChunk>> fut : futures) {
							List<EdgeChunk> workerChunks = fut.get();
							if (monitor != null && monitor.isCancelled()) {
								return new long[] { 0L, 0L };
							}
							for (EdgeChunk chunk : workerChunks) {
								if (chunk.hasIndirectSlots) {
									hasIndirectSlots = true;
								}
								if (chunk.hasIndexedWrites) {
									hasIndexedWrites = true;
								}
								if (chunk.incomplete) {
									anyIncomplete = true;
								}
								if (chunk.size > 0 || chunk.uncertainSize > 0) {
									chunks.add(chunk);
								}
							}
						}
					}
					finally {
						shutdownAndAwaitTermination(pool);
					}
				}
			}
		}

		if (monitor != null && monitor.isCancelled()) {
			return new long[] { 0L, 0L };
		}

		propagateUncertainIndexedWrites(chunks, monitor);

		if (monitor != null && monitor.isCancelled()) {
			return new long[] { 0L, 0L };
		}

		int totalRaw = 0;
		for (EdgeChunk chunk : chunks) {
			totalRaw += chunk.size;
		}

		long[] toKeysIn = new long[totalRaw];
		long[] toValsIn = new long[totalRaw];
		long[] fromKeysIn = new long[totalRaw];
		long[] fromValsIn = new long[totalRaw];
		int cursor = 0;
		for (EdgeChunk chunk : chunks) {
			for (int i = 0; i < chunk.size; i++) {
				long from = chunk.froms[i];
				long to = chunk.tos[i];
				long kindBits = ((long) (chunk.kinds[i] & 0xFF)) << 56;
				toKeysIn[cursor] = to;
				toValsIn[cursor] = kindBits | from;
				fromKeysIn[cursor] = from;
				fromValsIn[cursor] = kindBits | to;
				cursor++;
			}
		}

		CsrTable toCsr = buildCsr(toKeysIn, toValsIn);
		CsrTable fromCsr = buildCsr(fromKeysIn, fromValsIn);

		if (monitor != null && monitor.isCancelled()) {
			return new long[] { 0L, 0L };
		}

		int flags = (anyIncomplete ? 0 : FLAG_AARCH64_COMPLETE)
			| (hasIndirectSlots ? FLAG_HAS_INDIRECT_SLOTS : 0)
			| (hasIndexedWrites ? FLAG_HAS_INDEXED_WRITES : 0);
		writeCsrAtomic(outPath, flags, toCsr, fromCsr);

		return new long[] { toCsr.keys.length, toCsr.edges.length };
	}

	private static void shutdownAndAwaitTermination(ExecutorService pool) {
		pool.shutdownNow();
		boolean interrupted = Thread.interrupted();
		try {
			if (!pool.awaitTermination(30, TimeUnit.SECONDS)) {
				pool.shutdownNow();
				pool.awaitTermination(5, TimeUnit.SECONDS);
			}
		}
		catch (InterruptedException ie) {
			interrupted = true;
			pool.shutdownNow();
			try {
				pool.awaitTermination(5, TimeUnit.SECONDS);
			}
			catch (InterruptedException ignored) {
				// Best-effort drain before closing channel.
			}
		}
		finally {
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}

	private static List<MirrorBlock> loadMirrorBlocks(Program program, Path metaPath)
		throws IOException {
		String defaultSpaceName = null;
		Map<Long, MemoryBlock> progBlocksByStart = new HashMap<>();
		if (program != null) {
			if (program.getAddressFactory() != null
				&& program.getAddressFactory().getDefaultAddressSpace() != null) {
				defaultSpaceName = program.getAddressFactory().getDefaultAddressSpace().getName();
			}
			Memory memory = program.getMemory();
			if (memory != null) {
				for (MemoryBlock blk : memory.getBlocks()) {
					if (blk == null || blk.getStart() == null || blk.isOverlay()) {
						continue;
					}
					AddressSpace space = blk.getStart().getAddressSpace();
					if (space != null && space.isOverlaySpace()) {
						continue;
					}
					if (defaultSpaceName != null && space != null
						&& !defaultSpaceName.equals(space.getName())) {
						continue;
					}
					progBlocksByStart.put(blk.getStart().getOffset(), blk);
				}
			}
		}

		String json = Files.readString(metaPath, StandardCharsets.UTF_8);
		int blocksIdx = json.indexOf("\"blocks\"");
		if (blocksIdx < 0) {
			return new ArrayList<>();
		}
		int arrayStart = json.indexOf('[', blocksIdx);
		int arrayEnd = json.lastIndexOf(']');
		if (arrayStart < 0 || arrayEnd <= arrayStart) {
			return new ArrayList<>();
		}
		String arrayBody = json.substring(arrayStart + 1, arrayEnd);

		List<MirrorBlock> result = new ArrayList<>();
		Matcher objMatcher = BLOCK_OBJ_PATTERN.matcher(arrayBody);
		while (objMatcher.find()) {
			String body = objMatcher.group(1);
			Matcher sm = START_FIELD_PATTERN.matcher(body);
			Matcher zm = SIZE_FIELD_PATTERN.matcher(body);
			Matcher om = OFFSET_FIELD_PATTERN.matcher(body);
			if (!sm.find() || !zm.find() || !om.find()) {
				continue;
			}
			String rawStart = sm.group(1).trim();
			if (rawStart.contains("::")) {
				continue;
			}
			String spaceName = extractSpaceName(rawStart, body);
			if (!spaceName.isEmpty()) {
				if (spaceName.toLowerCase(Locale.ROOT).contains("overlay")) {
					continue;
				}
				if (defaultSpaceName != null && !defaultSpaceName.equals(spaceName)) {
					continue;
				}
			}
			long start = parseHexAddress(rawStart);
			long size = Long.parseLong(zm.group(1));
			long fileOffset = Long.parseLong(om.group(1));
			if (size <= 0 || fileOffset < 0) {
				continue;
			}
			MemoryBlock mb = progBlocksByStart.get(start);
			boolean executable = mb != null && mb.isExecute() && mb.isInitialized();
			boolean pointerSlot = mb != null && isPointerSlotBlock(mb.getName());
			result.add(new MirrorBlock(start, size, fileOffset, executable, pointerSlot));
		}
		return result;
	}

	private static String extractSpaceName(String rawStart, String blockJsonBody) {
		Matcher spm = SPACE_FIELD_PATTERN.matcher(blockJsonBody);
		if (spm.find()) {
			String sp = spm.group(1).trim();
			if (!sp.isEmpty()) {
				return sp;
			}
		}
		int colon = rawStart.lastIndexOf(':');
		if (colon > 0) {
			return rawStart.substring(0, colon).trim();
		}
		return "";
	}

	private static boolean isPointerSlotBlock(String blockName) {
		if (blockName == null) {
			return false;
		}
		if (POINTER_SLOT_BLOCKS.contains(blockName)) {
			return true;
		}
		return POINTER_SLOT_BLOCKS.contains(blockName.toLowerCase(Locale.ROOT));
	}

	private static long parseHexAddress(String text) {
		String s = text.trim();
		int colon = s.lastIndexOf(':');
		if (colon >= 0) {
			s = s.substring(colon + 1);
		}
		if (s.startsWith("0x") || s.startsWith("0X")) {
			s = s.substring(2);
		}
		return Long.parseUnsignedLong(s, 16);
	}

	private static long[] collectSortedFunctionEntries(Program program, TaskMonitor monitor) {
		if (program == null) {
			return new long[0];
		}
		FunctionManager fm = program.getFunctionManager();
		if (fm == null) {
			return new long[0];
		}
		int cap = Math.max(16, fm.getFunctionCount());
		long[] entries = new long[cap];
		int count = 0;
		FunctionIterator it = fm.getFunctions(true);
		while (it.hasNext()) {
			if ((count & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				break;
			}
			Function fn = it.next();
			if (fn == null || fn.getEntryPoint() == null) {
				continue;
			}
			if (count == entries.length) {
				entries = Arrays.copyOf(entries, entries.length * 2);
			}
			entries[count++] = fn.getEntryPoint().getOffset();
		}
		if (count < entries.length) {
			entries = Arrays.copyOf(entries, count);
		}
		// Sort strictly in unsigned ascending order to match Long.compareUnsigned lookups.
		for (int i = 0; i < entries.length; i++) {
			entries[i] ^= Long.MIN_VALUE;
		}
		Arrays.sort(entries);
		for (int i = 0; i < entries.length; i++) {
			entries[i] ^= Long.MIN_VALUE;
		}
		return entries;
	}

	private static List<ScanSlice> buildSlices(List<MirrorBlock> execBlocks) {
		List<ScanSlice> slices = new ArrayList<>();
		if (execBlocks.isEmpty()) {
			return slices;
		}
		// Fixed-size semantic chunks aligned to 4-byte instructions, independent of thread count,
		// so 1 thread and N threads always produce the exact same edge set.
		long chunkBytes = SEMANTIC_CHUNK_BYTES & ~3L;

		for (MirrorBlock blk : execBlocks) {
			long alignedSize = blk.size & ~3L;
			long pos = 0L;
			while (pos < alignedSize) {
				long end = Math.min(alignedSize, pos + chunkBytes);
				slices.add(new ScanSlice(blk, pos, end));
				pos = end;
			}
		}
		return slices;
	}

	private static int readFullyAt(FileChannel channel, ByteBuffer buf, long fileOffset)
		throws IOException {
		int total = 0;
		while (buf.hasRemaining()) {
			int n = channel.read(buf, fileOffset + total);
			if (n <= 0) {
				break;
			}
			total += n;
		}
		return total;
	}

	private static EdgeChunk scanSlice(
		FileChannel channel,
		long fileSize,
		ScanSlice slice,
		ByteBuffer readBuf,
		PointerSlotReader ptrSlotReader,
		long[] funcEntries,
		long[] blockStarts,
		long[] blockEnds,
		long[] blockFileOffsets,
		boolean[] blockIsPtrSlot,
		TaskMonitor monitor
	) throws IOException {
		EdgeChunk out = new EdgeChunk();
		long warmupBytes = (long) WARMUP_INSNS * 4L;
		long readStartInBlock = Math.max(0L, slice.startOffsetInBlock - warmupBytes);
		long readFileOffset = slice.block.fileOffset + readStartInBlock;
		long readLen = slice.endOffsetInBlock - readStartInBlock;
		if (readLen <= 0 || readFileOffset < 0 || readFileOffset + readLen > fileSize) {
			out.incomplete = true;
			return out;
		}

		long[] regVal = new long[32];
		byte[] regState = new byte[32];

		long emitStartPc = slice.block.start + slice.startOffsetInBlock;
		long firstPc = slice.block.start + readStartInBlock;
		int funcIdx = findFirstAtOrAfter(funcEntries, firstPc);
		int curFuncIdx = funcIdx - 1;

		long bytesProcessed = 0L;
		int insnGlobalIdx = 0;
		while (bytesProcessed < readLen) {
			if (monitor != null && monitor.isCancelled()) {
				break;
			}
			int chunkLen = (int) Math.min(READ_BUF_BYTES, readLen - bytesProcessed);
			readBuf.clear();
			readBuf.limit(chunkLen);
			int got = readFullyAt(channel, readBuf, readFileOffset + bytesProcessed);
			if (got < 4) {
				out.incomplete = true;
				break;
			}
			int insnCount = got >>> 2;
			long chunkFirstPc = firstPc + bytesProcessed;
			for (int i = 0; i < insnCount; i++, insnGlobalIdx++) {
				if ((insnGlobalIdx & 0xFFFF) == 0 && monitor != null && monitor.isCancelled()) {
					return out;
				}
				long pc = chunkFirstPc + ((long) i << 2);
				while (funcIdx < funcEntries.length && Long.compareUnsigned(funcEntries[funcIdx], pc) < 0) {
					curFuncIdx = funcIdx;
					funcIdx++;
				}
				if (funcIdx < funcEntries.length && funcEntries[funcIdx] == pc) {
					Arrays.fill(regState, REG_INVALID);
					curFuncIdx = funcIdx;
					funcIdx++;
				}

				boolean emit = Long.compareUnsigned(pc, emitStartPc) >= 0;
				int w = readBuf.getInt(i << 2);

				// 1. ADRP Xd, #imm21
				if ((w & 0x9F000000) == 0x90000000) {
					int rd = w & 0x1F;
					if (rd != 31) {
						int imm21 = (((w >>> 5) & 0x7FFFF) << 2) | ((w >>> 29) & 0x3);
						long simm = ((long) imm21 << 43) >> 43;
						regVal[rd] = (pc & ~0xFFFL) + (simm << 12);
						regState[rd] = REG_PAGE;
					}
					continue;
				}

				// 2. ADR Xd, #imm21
				if ((w & 0x9F000000) == 0x10000000) {
					int rd = w & 0x1F;
					int imm21 = (((w >>> 5) & 0x7FFFF) << 2) | ((w >>> 29) & 0x3);
					long simm = ((long) imm21 << 43) >> 43;
					long target = pc + simm;
					if (rd != 31) {
						regVal[rd] = target;
						regState[rd] = REG_ADDR;
					}
					if (emit && isAddressInBlocks(target, blockStarts, blockEnds) >= 0) {
						out.add(pc, target, KIND_DATA);
					}
					continue;
				}

				// 3. ADD Xd, Xn, #imm12{, LSL #12} (64-bit)
				if ((w & 0xFF800000) == 0x91000000) {
					int rd = w & 0x1F;
					int rn = (w >>> 5) & 0x1F;
					if (rn != 31 && hasTrackedAddr(regState[rn])) {
						long imm = (w >>> 10) & 0xFFFL;
						if ((w & 0x00400000) != 0) {
							imm <<= 12;
						}
						long target = regVal[rn] + imm;
						if (rd != 31) {
							regVal[rd] = target;
							regState[rd] = REG_ADDR;
						}
						if (emit) {
							int blkIdx = isAddressInBlocks(target, blockStarts, blockEnds);
							if (blkIdx >= 0) {
								out.add(pc, target, KIND_DATA);
								maybeEmitPointerSlot(
									ptrSlotReader,
									fileSize,
									pc,
									target,
									blkIdx,
									blockStarts,
									blockEnds,
									blockFileOffsets,
									blockIsPtrSlot,
									out
								);
							}
						}
					}
					else if (rd != 31) {
						if (rn != 31 && regState[rn] == REG_CONST) {
							long imm = (w >>> 10) & 0xFFFL;
							if ((w & 0x00400000) != 0) {
								imm <<= 12;
							}
							regVal[rd] = regVal[rn] + imm;
							regState[rd] = REG_CONST;
						}
						else {
							regState[rd] = REG_INVALID;
						}
					}
					continue;
				}

				// 3b. Move Wide Immediate: MOVN / MOVZ / MOVK (tracks constant offsets for indexed stores)
				if ((w & 0x1F800000) == 0x12800000) {
					int rd = w & 0x1F;
					if (rd != 31) {
						int sf = (w >>> 31) & 0x1;
						int opc = (w >>> 29) & 0x3;
						int hw = (w >>> 21) & 0x3;
						if (opc == 1 || (sf == 0 && hw >= 2)) {
							regState[rd] = REG_INVALID;
						}
						else {
							long imm16 = (w >>> 5) & 0xFFFFL;
							int shift = hw * 16;
							if (opc == 2) {
								long val = imm16 << shift;
								regVal[rd] = (sf == 0) ? (val & 0xFFFFFFFFL) : val;
								regState[rd] = REG_CONST;
							}
							else if (opc == 0) {
								long val = ~(imm16 << shift);
								regVal[rd] = (sf == 0) ? (val & 0xFFFFFFFFL) : val;
								regState[rd] = REG_CONST;
							}
							else if (regState[rd] == REG_CONST) {
								long base = (sf == 0) ? (regVal[rd] & 0xFFFFFFFFL) : regVal[rd];
								long val = (base & ~(0xFFFFL << shift)) | (imm16 << shift);
								regVal[rd] = (sf == 0) ? (val & 0xFFFFFFFFL) : val;
							}
							else {
								regState[rd] = REG_INVALID;
							}
						}
					}
					continue;
				}

				// 4. LDR / STR unsigned offset
				if ((w & 0x3B000000) == 0x39000000) {
					int size = (w >>> 30) & 0x3;
					int v = (w >>> 26) & 0x1;
					int opc = (w >>> 22) & 0x3;
					boolean isPrefetch = (v == 0 && size == 3 && opc == 2);
					if (!isPrefetch) {
						int scale = (v == 1 && size == 0 && (opc & 2) != 0) ? 16 : (1 << size);
						long offset = (long) ((w >>> 10) & 0xFFF) * scale;
						int rn = (w >>> 5) & 0x1F;
						int rt = w & 0x1F;
						boolean isStore = (v == 0) ? (opc == 0) : ((opc & 1) == 0);

						if (rn != 31 && hasTrackedAddr(regState[rn]) && emit) {
							long target = regVal[rn] + offset;
							if (isStore) {
								emitWriteSpan(
									out, pc, target, scale, ptrSlotReader, fileSize,
									blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
								);
							}
							else {
								emitTargetEdge(
									out,
									pc,
									target,
									KIND_READ,
									true,
									ptrSlotReader,
									fileSize,
									blockStarts,
									blockEnds,
									blockFileOffsets,
									blockIsPtrSlot
								);
							}
						}
						if (!isStore && v == 0 && rt != 31) {
							regState[rt] = REG_INVALID;
						}
					}
					continue;
				}

				// 4b. STP / LDP / STNP / LDNP / STGP (signed-offset, pre-index, post-index, non-temporal)
				if ((w & 0x3A000000) == 0x28000000) {
					int opc = (w >>> 30) & 0x3;
					if (opc != 3) {
						int v = (w >>> 26) & 0x1;
						int mode = (w >>> 23) & 0x3;
						boolean isLoad = ((w >>> 22) & 0x1) != 0;
						int shift = (v == 1) ? (2 + opc) : (opc == 0 ? 2 : (opc == 1 ? (isLoad ? 2 : 4) : 3));
						long simm7 = (((long) ((w >>> 15) & 0x7F)) << 57) >> 57;
						long offset = simm7 << shift;
						boolean isStgp = (v == 0 && opc == 1 && !isLoad);
						long elemBytes = isStgp ? 8L : (1L << shift);
						int rn = (w >>> 5) & 0x1F;
						int rt = w & 0x1F;
						int rt2 = (w >>> 10) & 0x1F;

						if (rn != 31 && hasTrackedAddr(regState[rn])) {
							long memAddr = (mode == 1) ? regVal[rn] : (regVal[rn] + offset);
							if (emit) {
								if (isLoad) {
									emitTargetEdge(
										out, pc, memAddr, KIND_READ, true, ptrSlotReader, fileSize,
										blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
									);
									emitTargetEdge(
										out, pc, memAddr + elemBytes, KIND_READ, true, ptrSlotReader,
										fileSize, blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
									);
								}
								else {
									emitWriteSpan(
										out, pc, memAddr, elemBytes, ptrSlotReader, fileSize,
										blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
									);
									emitWriteSpan(
										out, pc, memAddr + elemBytes, elemBytes, ptrSlotReader,
										fileSize, blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
									);
								}
							}
							if (mode == 1 || mode == 3) {
								regVal[rn] = regVal[rn] + offset;
								regState[rn] = REG_ADDR;
							}
						}
						if (isLoad && v == 0) {
							if (rt != 31) {
								regState[rt] = REG_INVALID;
							}
							if (rt2 != 31) {
								regState[rt2] = REG_INVALID;
							}
						}
					}
					continue;
				}

				// 4c. STLUR / LDAPUR (Armv8.4 unscaled store-release / load-acquire)
				if ((w & 0x3F200C00) == 0x19000000) {
					int size = (w >>> 30) & 0x3;
					int opc = (w >>> 22) & 0x3;
					int rn = (w >>> 5) & 0x1F;
					int rt = w & 0x1F;
					long simm9 = (((long) ((w >>> 12) & 0x1FF)) << 55) >> 55;
					boolean isStore = (opc == 0);
					if (rn != 31 && hasTrackedAddr(regState[rn]) && emit) {
						long target = regVal[rn] + simm9;
						if (isStore) {
							emitWriteSpan(
								out, pc, target, 1L << size, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
						}
						else {
							emitTargetEdge(
								out, pc, target, KIND_READ, true, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
						}
					}
					if (!isStore && rt != 31) {
						regState[rt] = REG_INVALID;
					}
					continue;
				}

				// 4d. STUR / LDUR / pre-indexed / post-indexed / STTR / LDTR
				if ((w & 0x3B200000) == 0x38000000) {
					int size = (w >>> 30) & 0x3;
					int v = (w >>> 26) & 0x1;
					int opc = (w >>> 22) & 0x3;
					int op2 = (w >>> 10) & 0x3;
					boolean isPrefetch = (v == 0 && size == 3 && opc == 2 && op2 == 0);
					if (!isPrefetch) {
						boolean isStore = (v == 0) ? (opc == 0) : ((opc & 1) == 0);
						int accessBytes = (v == 1 && size == 0 && (opc & 2) != 0) ? 16 : (1 << size);
						long simm9 = (((long) ((w >>> 12) & 0x1FF)) << 55) >> 55;
						int rn = (w >>> 5) & 0x1F;
						int rt = w & 0x1F;
						if (rn != 31 && hasTrackedAddr(regState[rn])) {
							long memAddr = (op2 == 1) ? regVal[rn] : (regVal[rn] + simm9);
							if (emit) {
								if (isStore) {
									emitWriteSpan(
										out, pc, memAddr, accessBytes, ptrSlotReader, fileSize,
										blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
									);
								}
								else {
									emitTargetEdge(
										out, pc, memAddr, KIND_READ, true, ptrSlotReader, fileSize,
										blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
									);
								}
							}
							if (op2 == 1 || op2 == 3) {
								regVal[rn] = regVal[rn] + simm9;
								regState[rn] = REG_ADDR;
							}
						}
						if (!isStore && v == 0 && rt != 31) {
							regState[rt] = REG_INVALID;
						}
					}
					continue;
				}

				// 4e. LSE Atomics (STADD/LDADD/STCLR/STEOR/STSET/SWP/etc.) & LDAPR
				if ((w & 0x3F200C00) == 0x38200000) {
					int size = (w >>> 30) & 0x3;
					int rn = (w >>> 5) & 0x1F;
					int rt = w & 0x1F;
					boolean isLdapr = (w & 0x3FFFFC00) == 0x38BFC000;
					if (rn != 31 && hasTrackedAddr(regState[rn]) && emit) {
						if (isLdapr) {
							emitTargetEdge(
								out, pc, regVal[rn], KIND_READ, true, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
						}
						else {
							emitWriteSpan(
								out, pc, regVal[rn], 1L << size, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
						}
					}
					if (rt != 31) {
						regState[rt] = REG_INVALID;
					}
					continue;
				}

				// 4f. Register-offset STR / LDR & PAC LDRAA / LDRAB
				if ((w & 0x3B200000) == 0x38200000) {
					if ((w & 0x00000C00) == 0x00000800) {
						int size = (w >>> 30) & 0x3;
						int v = (w >>> 26) & 0x1;
						int opc = (w >>> 22) & 0x3;
						boolean isPrefetch = (v == 0 && size == 3 && opc == 2);
						if (!isPrefetch) {
							boolean isStore = (v == 0) ? (opc == 0) : ((opc & 1) == 0);
							int accessBytes = (v == 1 && size == 0 && (opc & 2) != 0) ? 16 : (1 << size);
							int rn = (w >>> 5) & 0x1F;
							int rm = (w >>> 16) & 0x1F;
							int rt = w & 0x1F;
							int option = (w >>> 13) & 0x7;
							int sBit = (w >>> 12) & 0x1;
							int shift = (sBit == 1)
								? ((v == 1 && size == 0 && (opc & 2) != 0) ? 4 : size)
								: 0;
							if (emit) {
								byte kind = isStore ? KIND_WRITE : KIND_READ;
								boolean rnAddr = rn != 31 && hasTrackedAddr(regState[rn]);
								boolean rmConst = (rm == 31) || (regState[rm] == REG_CONST);
								boolean rmAddr = (option == 3) && rm != 31 && hasTrackedAddr(regState[rm]);
								boolean rnConst = (rn != 31) && (regState[rn] == REG_CONST);
								if (rnAddr && rmConst && isValidRegExtendOption(option)) {
									long idxOff = evalRegisterOffset(rm == 31 ? 0L : regVal[rm], option, shift);
									long eff = regVal[rn] + idxOff;
									if (isStore) {
										emitWriteSpan(
											out, pc, eff, accessBytes, ptrSlotReader, fileSize,
											blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
										);
									}
									else {
										emitTargetEdge(
											out, pc, eff, KIND_READ, true, ptrSlotReader, fileSize,
											blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
										);
									}
								}
								else if (rmAddr && rnConst && shift == 0) {
									long eff = regVal[rm] + regVal[rn];
									if (isStore) {
										emitWriteSpan(
											out, pc, eff, accessBytes, ptrSlotReader, fileSize,
											blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
										);
									}
									else {
										emitTargetEdge(
											out, pc, eff, KIND_READ, true, ptrSlotReader, fileSize,
											blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
										);
									}
								}
								else {
									if (rnAddr) {
										emitTargetEdge(
											out, pc, regVal[rn], kind, false, ptrSlotReader, fileSize,
											blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
										);
										if (isStore) {
											recordUncertainIndexedWrite(
												out, pc, regVal[rn], regState[rn], blockStarts, blockEnds
											);
										}
									}
									if (rmAddr) {
										emitTargetEdge(
											out, pc, regVal[rm], kind, false, ptrSlotReader, fileSize,
											blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
										);
										if (isStore) {
											recordUncertainIndexedWrite(
												out, pc, regVal[rm], regState[rm], blockStarts, blockEnds
											);
										}
									}
									if (isStore && rn != 31) {
										out.hasIndexedWrites = true;
									}
								}
							}
							if (!isStore && v == 0 && rt != 31) {
								regState[rt] = REG_INVALID;
							}
						}
					}
					else if ((w & 0xFF200400) == 0xF8200400) {
						int rn = (w >>> 5) & 0x1F;
						int rt = w & 0x1F;
						boolean wb = ((w >>> 11) & 0x1) != 0;
						long raw10 = (((w >>> 22) & 0x1) << 9) | ((w >>> 12) & 0x1FF);
						long offset = ((raw10 << 54) >> 54) << 3;
						if (rn != 31 && hasTrackedAddr(regState[rn])) {
							long target = regVal[rn] + offset;
							if (emit) {
								emitTargetEdge(
									out, pc, target, KIND_READ, true, ptrSlotReader, fileSize,
									blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
								);
							}
							if (wb) {
								regVal[rn] = target;
								regState[rn] = REG_ADDR;
							}
						}
						if (rt != 31) {
							regState[rt] = REG_INVALID;
						}
					}
					continue;
				}

				// 4g. Load/Store Exclusive, Store-Release/Load-Acquire (STLR/LDAR/STXR/STLXR), CAS/CASP
				if ((w & 0x3F000000) == 0x08000000) {
					int size = (w >>> 30) & 0x3;
					int o2 = (w >>> 23) & 0x1;
					int lBit = (w >>> 22) & 0x1;
					int o1 = (w >>> 21) & 0x1;
					int rs = (w >>> 16) & 0x1F;
					int rt2 = (w >>> 10) & 0x1F;
					int rn = (w >>> 5) & 0x1F;
					int rt = w & 0x1F;
					boolean isCas = (o2 == 1 && o1 == 1);
					boolean isCasp = (((w >>> 31) & 0x1) == 0 && o2 == 0 && o1 == 1);
					boolean isWrite = isCas || isCasp || (lBit == 0);
					boolean isPair = isCasp || (!isCas && o1 == 1);

					if (rn != 31 && hasTrackedAddr(regState[rn]) && emit) {
						long baseAddr = regVal[rn];
						long elemBytes = isCasp ? (4L << (size & 1)) : (1L << size);
						if (isWrite) {
							emitWriteSpan(
								out, pc, baseAddr, elemBytes, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
							if (isPair) {
								emitWriteSpan(
									out, pc, baseAddr + elemBytes, elemBytes, ptrSlotReader,
									fileSize, blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
								);
							}
						}
						else {
							emitTargetEdge(
								out, pc, baseAddr, KIND_READ, true, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
							if (isPair) {
								emitTargetEdge(
									out, pc, baseAddr + elemBytes, KIND_READ, true, ptrSlotReader,
									fileSize, blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
								);
							}
						}
					}
					if (isCas) {
						if (rs != 31) {
							regState[rs] = REG_INVALID;
						}
					}
					else if (isCasp) {
						if (rs != 31) {
							regState[rs] = REG_INVALID;
						}
						int rs2 = (rs + 1) & 0x1F;
						if (rs2 != 31) {
							regState[rs2] = REG_INVALID;
						}
					}
					else if (lBit == 0) {
						if (o2 == 0 && rs != 31) {
							regState[rs] = REG_INVALID;
						}
					}
					else {
						if (rt != 31) {
							regState[rt] = REG_INVALID;
						}
						if (o1 == 1 && rt2 != 31) {
							regState[rt2] = REG_INVALID;
						}
					}
					continue;
				}

				// 5. LDR literal (PC-relative)
				if ((w & 0x3B000000) == 0x18000000) {
					int size = (w >>> 30) & 0x3;
					int v = (w >>> 26) & 0x1;
					if (!(v == 0 && size == 3)) {
						int imm19 = (w >>> 5) & 0x7FFFF;
						long simm = ((long) imm19 << 45) >> 45;
						long target = pc + (simm << 2);
						int rt = w & 0x1F;
						if (emit) {
							emitTargetEdge(
								out, pc, target, KIND_READ, true, ptrSlotReader, fileSize,
								blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
							);
						}
						if (v == 0 && rt != 31) {
							regState[rt] = REG_INVALID;
						}
					}
					continue;
				}

				// 6. BL imm26 -> emit KIND_CALL and clear caller-saved X0..X18, X30; keep X19..X28
				if ((w & 0xFC000000) == 0x94000000) {
					if (emit) {
						long target = decodeBranchTarget(pc, w);
						if (isAddressInBlocks(target, blockStarts, blockEnds) >= 0) {
							out.add(pc, target, KIND_CALL);
						}
					}
					clearCallerSaved(regState);
					continue;
				}

				// 6b. BLR / BLRAA / BLRAB / BLRAAZ / BLRABZ -> clear caller-saved X0..X18, X30; keep X19..X28
				if (isIndirectCall(w)) {
					clearCallerSaved(regState);
					continue;
				}

				// 7. Unconditional branch B imm26 -> emit KIND_CALL only for verified external tail-call
				//    to another function start; always clear all registers.
				if ((w & 0xFC000000) == 0x14000000) {
					if (emit) {
						long target = decodeBranchTarget(pc, w);
						if (target != pc) {
							int targetFuncIdx = binarySearchUnsigned(funcEntries, target);
							if (targetFuncIdx >= 0 && targetFuncIdx != curFuncIdx
								&& isAddressInBlocks(target, blockStarts, blockEnds) >= 0) {
								out.add(pc, target, KIND_CALL);
							}
						}
					}
					Arrays.fill(regState, REG_INVALID);
					continue;
				}

				// 7b. RET / ERET / BR / BRAA / BRAB -> clear all registers
				if ((w & 0xFE000000) == 0xD6000000) {
					Arrays.fill(regState, REG_INVALID);
					continue;
				}

				// 8. MOV Xd, Xm / MOV Wd, Wm (ORR Xd/Wd, XZR/WZR, Xm/Wm)
				if ((w & 0x7FE0FFE0) == 0x2A0003E0) {
					int rd = w & 0x1F;
					int rm = (w >>> 16) & 0x1F;
					boolean sf64 = ((w >>> 31) & 0x1) != 0;
					if (rd != 31) {
						if (rm == 31) {
							regVal[rd] = 0L;
							regState[rd] = REG_CONST;
						}
						else if (sf64 && regState[rm] != REG_INVALID) {
							regVal[rd] = regVal[rm];
							regState[rd] = regState[rm];
						}
						else if (!sf64 && regState[rm] == REG_CONST) {
							regVal[rd] = regVal[rm] & 0xFFFFFFFFL;
							regState[rd] = REG_CONST;
						}
						else {
							regState[rd] = REG_INVALID;
						}
					}
					continue;
				}

				// 9. Unhandled GPR-writing instructions invalidate Rd to prevent stale register reuse
				if (writesGeneralRegisterRd(w)) {
					int rd = w & 0x1F;
					if (rd != 31) {
						regState[rd] = REG_INVALID;
					}
				}
			}
			bytesProcessed += got;
			if (got < chunkLen) {
				out.incomplete = true;
				break;
			}
		}

		return out;
	}

	private static boolean hasTrackedAddr(byte state) {
		return state == REG_PAGE || state == REG_ADDR;
	}

	private static boolean isValidRegExtendOption(int option) {
		return option == 2 || option == 3 || option == 6 || option == 7;
	}

	private static long evalRegisterOffset(long rmVal, int option, int shift) {
		return switch (option) {
			case 2 -> (rmVal & 0xFFFFFFFFL) << shift; // UXTW
			case 3, 7 -> rmVal << shift;              // LSL / UXTX / SXTX
			case 6 -> ((long) (int) rmVal) << shift;  // SXTW
			default -> 0L;
		};
	}

	private static void emitWriteSpan(
		EdgeChunk out,
		long pc,
		long target,
		long accessBytes,
		PointerSlotReader ptrSlotReader,
		long fileSize,
		long[] blockStarts,
		long[] blockEnds,
		long[] blockFileOffsets,
		boolean[] blockIsPtrSlot
	) {
		emitTargetEdge(
			out, pc, target, KIND_WRITE, false, ptrSlotReader, fileSize,
			blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
		);
		long effBytes = Math.max(1L, accessBytes);
		long firstAligned = target & ~3L;
		long lastAligned = (target + effBytes - 1L) & ~3L;
		for (long slot = firstAligned; Long.compareUnsigned(slot, lastAligned) <= 0; slot += 4L) {
			if (slot != target) {
				emitTargetEdge(
					out, pc, slot, KIND_WRITE, false, ptrSlotReader, fileSize,
					blockStarts, blockEnds, blockFileOffsets, blockIsPtrSlot
				);
			}
			if (slot == lastAligned) {
				break;
			}
		}
	}

	private static void recordUncertainIndexedWrite(
		EdgeChunk out,
		long pc,
		long baseAddr,
		byte baseState,
		long[] blockStarts,
		long[] blockEnds
	) {
		int blkIdx = isAddressInBlocks(baseAddr, blockStarts, blockEnds);
		if (blkIdx >= 0) {
			out.addUncertainWriteSpan(pc, blockStarts[blkIdx], blockEnds[blkIdx]);
		}
		if (baseState == REG_PAGE) {
			long pageStart = baseAddr & ~0xFFFL;
			long pageEnd = pageStart + 0x1000L;
			int firstIdx = findFirstAtOrAfter(blockEnds, pageStart + 1L);
			for (int i = Math.max(0, firstIdx); i < blockStarts.length; i++) {
				if (Long.compareUnsigned(blockStarts[i], pageEnd) >= 0) {
					break;
				}
				if (i != blkIdx && Long.compareUnsigned(blockEnds[i], pageStart) > 0) {
					out.addUncertainWriteSpan(pc, blockStarts[i], blockEnds[i]);
				}
			}
		}
	}

	private static int compareSpanOrder(int a, int b, long[] starts, long[] froms) {
		int c = Long.compareUnsigned(starts[a], starts[b]);
		return (c != 0) ? c : Long.compareUnsigned(froms[a], froms[b]);
	}

	private static void siftDownSpanOrder(
		int[] order, int root, int end, long[] starts, long[] froms
	) {
		int cur = root;
		while (true) {
			int left = (cur << 1) + 1;
			if (left >= end) {
				break;
			}
			int largest = cur;
			if (compareSpanOrder(order[left], order[largest], starts, froms) > 0) {
				largest = left;
			}
			int right = left + 1;
			if (right < end && compareSpanOrder(order[right], order[largest], starts, froms) > 0) {
				largest = right;
			}
			if (largest == cur) {
				break;
			}
			int tmp = order[cur];
			order[cur] = order[largest];
			order[largest] = tmp;
			cur = largest;
		}
	}

	private static long normalizeUncertainSpanEnd(long spanStart, long spanEnd) {
		if (spanEnd == spanStart) {
			return spanStart & ADDR_MASK;
		}
		if (spanEnd != 0L && Long.compareUnsigned(spanEnd, spanStart) < 0) {
			return spanStart & ADDR_MASK;
		}
		long lo = spanStart & ADDR_MASK;
		long len = spanEnd - spanStart;
		long maxLen = (ADDR_MASK + 1L) - lo;
		return (Long.compareUnsigned(len, maxLen) >= 0) ? (ADDR_MASK + 1L) : (lo + len);
	}

	private static int coalesceUncertainSpans(
		long[] froms, long[] starts, long[] ends, int count
	) {
		if (count <= 0) {
			return 0;
		}
		int valid = 0;
		for (int i = 0; i < count; i++) {
			long lo = starts[i] & ADDR_MASK;
			long hi = normalizeUncertainSpanEnd(starts[i], ends[i]);
			if (Long.compareUnsigned(hi, lo) <= 0) {
				continue;
			}
			froms[valid] = froms[i] & ADDR_MASK;
			starts[valid] = lo;
			ends[valid] = hi;
			valid++;
		}
		if (valid <= 1) {
			return valid;
		}
		int[] order = new int[valid];
		for (int i = 0; i < valid; i++) {
			order[i] = i;
		}
		for (int i = (valid >>> 1) - 1; i >= 0; i--) {
			siftDownSpanOrder(order, i, valid, starts, froms);
		}
		for (int end = valid - 1; end > 0; end--) {
			int tmp = order[0];
			order[0] = order[end];
			order[end] = tmp;
			siftDownSpanOrder(order, 0, end, starts, froms);
		}

		long[] mergedFroms = new long[valid];
		long[] mergedStarts = new long[valid];
		long[] mergedEnds = new long[valid];
		int first = order[0];
		long curFrom = froms[first];
		long curStart = starts[first];
		long curEnd = ends[first];
		int out = 0;
		for (int i = 1; i < valid; i++) {
			int idx = order[i];
			long f = froms[idx];
			long s = starts[idx];
			long e = ends[idx];
			if (Long.compareUnsigned(s, curEnd) <= 0) {
				if (Long.compareUnsigned(e, curEnd) > 0) {
					curEnd = e;
				}
				if (Long.compareUnsigned(f, curFrom) < 0) {
					curFrom = f;
				}
			}
			else {
				mergedFroms[out] = curFrom;
				mergedStarts[out] = curStart;
				mergedEnds[out] = curEnd;
				out++;
				curFrom = f;
				curStart = s;
				curEnd = e;
			}
		}
		mergedFroms[out] = curFrom;
		mergedStarts[out] = curStart;
		mergedEnds[out] = curEnd;
		out++;

		System.arraycopy(mergedFroms, 0, froms, 0, out);
		System.arraycopy(mergedStarts, 0, starts, 0, out);
		System.arraycopy(mergedEnds, 0, ends, 0, out);
		return out;
	}

	static void propagateUncertainIndexedWrites(List<EdgeChunk> chunks) {
		propagateUncertainIndexedWrites(chunks, null);
	}

	static void propagateUncertainIndexedWrites(List<EdgeChunk> chunks, TaskMonitor monitor) {
		if (monitor != null && monitor.isCancelled()) {
			return;
		}
		int spanCount = 0;
		for (EdgeChunk chunk : chunks) {
			spanCount += chunk.uncertainSize;
		}
		if (spanCount == 0) {
			return;
		}
		long[] spanFroms = new long[spanCount];
		long[] spanStarts = new long[spanCount];
		long[] spanEnds = new long[spanCount];
		int cur = 0;
		for (EdgeChunk chunk : chunks) {
			for (int i = 0; i < chunk.uncertainSize; i++) {
				spanFroms[cur] = chunk.uncertainFroms[i];
				spanStarts[cur] = chunk.uncertainStarts[i];
				spanEnds[cur] = chunk.uncertainEnds[i];
				cur++;
			}
		}
		int mergedCount = coalesceUncertainSpans(spanFroms, spanStarts, spanEnds, spanCount);
		if (mergedCount == 0 || (monitor != null && monitor.isCancelled())) {
			return;
		}
		long minSpanLo = spanStarts[0];
		long maxSpanHi = spanEnds[mergedCount - 1];

		int readCount = 0;
		for (EdgeChunk chunk : chunks) {
			if (monitor != null && monitor.isCancelled()) {
				return;
			}
			for (int i = 0; i < chunk.size; i++) {
				if (chunk.kinds[i] == KIND_READ) {
					long to = chunk.tos[i];
					if (Long.compareUnsigned(to, minSpanLo) >= 0
						&& Long.compareUnsigned(to, maxSpanHi) < 0) {
						readCount++;
					}
				}
			}
		}
		if (readCount == 0) {
			return;
		}
		long[] readTargets = new long[readCount];
		int rPos = 0;
		for (EdgeChunk chunk : chunks) {
			for (int i = 0; i < chunk.size; i++) {
				if (chunk.kinds[i] == KIND_READ) {
					long to = chunk.tos[i];
					if (Long.compareUnsigned(to, minSpanLo) >= 0
						&& Long.compareUnsigned(to, maxSpanHi) < 0) {
						readTargets[rPos++] = to ^ Long.MIN_VALUE;
					}
				}
			}
		}
		if (monitor != null && monitor.isCancelled()) {
			return;
		}
		Arrays.sort(readTargets, 0, rPos);
		int uniq = 0;
		for (int i = 0; i < rPos; i++) {
			long v = readTargets[i] ^ Long.MIN_VALUE;
			if (uniq == 0 || v != readTargets[uniq - 1]) {
				readTargets[uniq++] = v;
			}
		}
		EdgeChunk synthetic = new EdgeChunk();
		int spanIdx = 0;
		for (int r = 0; r < uniq; r++) {
			if ((r & 0x3FFF) == 0 && monitor != null && monitor.isCancelled()) {
				return;
			}
			long target = readTargets[r];
			while (spanIdx < mergedCount && Long.compareUnsigned(spanEnds[spanIdx], target) <= 0) {
				spanIdx++;
			}
			if (spanIdx >= mergedCount) {
				break;
			}
			if (Long.compareUnsigned(target, spanStarts[spanIdx]) >= 0) {
				synthetic.add(spanFroms[spanIdx], target, KIND_WRITE);
			}
		}
		if (synthetic.size > 0) {
			chunks.add(synthetic);
		}
	}

	private static void emitTargetEdge(
		EdgeChunk out,
		long pc,
		long target,
		byte kind,
		boolean followPtrSlot,
		PointerSlotReader ptrSlotReader,
		long fileSize,
		long[] blockStarts,
		long[] blockEnds,
		long[] blockFileOffsets,
		boolean[] blockIsPtrSlot
	) {
		int blkIdx = isAddressInBlocks(target, blockStarts, blockEnds);
		if (blkIdx < 0) {
			return;
		}
		out.add(pc, target, kind);
		if (followPtrSlot) {
			maybeEmitPointerSlot(
				ptrSlotReader,
				fileSize,
				pc,
				target,
				blkIdx,
				blockStarts,
				blockEnds,
				blockFileOffsets,
				blockIsPtrSlot,
				out
			);
		}
	}

	private static boolean isIndirectCall(int w) {
		return (w & 0xFFFFFC1F) == 0xD63F0000      // BLR Xn
			|| (w & 0xFFFFF81F) == 0xD63F081F      // BLRAAZ Xn, BLRABZ Xn
			|| (w & 0xFFFFF800) == 0xD73F0800;     // BLRAA Xn, Xm, BLRAB Xn, Xm
	}

	private static boolean writesGeneralRegisterRd(int w) {
		// Data Processing - Immediate (ADR/ADRP, ADD/SUB/ADDG/SUBG, logical imm, MOVZ/MOVN/MOVK, bitfield, extract)
		if ((w & 0x1C000000) == 0x10000000) {
			return true;
		}
		// Data Processing - Register (logical, add/sub, adc/sbc, CSEL, 1/2/3-source; exclude CCMP/CCMN)
		if ((w & 0x0E000000) == 0x0A000000) {
			return (w & 0x1FE00000) != 0x1A400000;
		}
		// MRS / SYSL reading system register into Xt
		if ((w & 0xFFF00000) == 0xD5300000 || (w & 0xFFF80000) == 0xD5280000) {
			return true;
		}
		// Scalar FP -> GPR conversions/FMOV
		if ((w & 0x5F20FC00) == 0x1E200000) {
			int op = (w >>> 16) & 0x7;
			return op == 0 || op == 1 || op == 4 || op == 5 || (op == 6 && (((w >>> 19) & 0x3) <= 1));
		}
		// SIMD UMOV / SMOV element -> GPR
		return (w & 0xBFE0FC00) == 0x0E003C00 || (w & 0xBFE0FC00) == 0x0E002C00;
	}

	private static void maybeEmitPointerSlot(
		PointerSlotReader ptrSlotReader,
		long fileSize,
		long pc,
		long slotAddr,
		int blkIdx,
		long[] blockStarts,
		long[] blockEnds,
		long[] blockFileOffsets,
		boolean[] blockIsPtrSlot,
		EdgeChunk out
	) {
		if (!blockIsPtrSlot[blkIdx]) {
			return;
		}
		long offsetInBlk = slotAddr - blockStarts[blkIdx];
		if (offsetInBlk < 0 || slotAddr + 8L > blockEnds[blkIdx]) {
			return;
		}
		long filePos = blockFileOffsets[blkIdx] + offsetInBlk;
		if (filePos < 0 || filePos + 8L > fileSize) {
			return;
		}
		try {
			long raw = ptrSlotReader.readLongLE(filePos);
			if (raw == 0L) {
				return;
			}
			long deref = raw;
			if (isAddressInBlocks(deref, blockStarts, blockEnds) < 0) {
				deref = raw & PAC_ADDR_MASK;
				if (deref == 0L || isAddressInBlocks(deref, blockStarts, blockEnds) < 0) {
					return;
				}
			}
			if (deref != slotAddr) {
				out.add(pc, deref, KIND_DATA);
				out.hasIndirectSlots = true;
			}
		}
		catch (IOException ignored) {
			// Best-effort secondary dereference.
		}
	}

	private static void clearCallerSaved(byte[] regState) {
		for (int r = 0; r <= 18; r++) {
			regState[r] = REG_INVALID;
		}
		regState[30] = REG_INVALID;
	}

	private static long decodeBranchTarget(long pc, int w) {
		int imm26 = w & 0x03FFFFFF;
		long simm = ((long) imm26 << 38) >> 38;
		return pc + (simm << 2);
	}

	private static int binarySearchUnsigned(long[] sortedUnsigned, long target) {
		int lo = 0;
		int hi = sortedUnsigned.length - 1;
		while (lo <= hi) {
			int mid = (lo + hi) >>> 1;
			int cmp = Long.compareUnsigned(sortedUnsigned[mid], target);
			if (cmp < 0) {
				lo = mid + 1;
			}
			else if (cmp > 0) {
				hi = mid - 1;
			}
			else {
				return mid;
			}
		}
		return -1;
	}

	private static int findFirstAtOrAfter(long[] sortedUnsigned, long target) {
		int lo = 0;
		int hi = sortedUnsigned.length;
		while (lo < hi) {
			int mid = (lo + hi) >>> 1;
			if (Long.compareUnsigned(sortedUnsigned[mid], target) < 0) {
				lo = mid + 1;
			}
			else {
				hi = mid;
			}
		}
		return lo;
	}

	private static int isAddressInBlocks(long addr, long[] starts, long[] ends) {
		int lo = 0;
		int hi = starts.length - 1;
		while (lo <= hi) {
			int mid = (lo + hi) >>> 1;
			if (Long.compareUnsigned(addr, starts[mid]) < 0) {
				hi = mid - 1;
			}
			else if (Long.compareUnsigned(addr, ends[mid]) >= 0) {
				lo = mid + 1;
			}
			else {
				return mid;
			}
		}
		return -1;
	}

	/**
	 * Builds a deduplicated CSR table sorted by ascending unsigned {@code keys} (and ascending
	 * unsigned {@code vals} within each key) using 7-pass 8-bit LSD radix sort on 56-bit keys.
	 */
	private static CsrTable buildCsr(long[] keys, long[] vals) {
		int n = keys.length;
		if (n == 0) {
			return new CsrTable(new long[0], new int[] { 0 }, new long[0]);
		}

		radixSortPairs(keys, vals);

		// Sort within each equal-key run and deduplicate identical (key, val) pairs.
		int uniqueKeys = 0;
		int writePos = 0;
		int i = 0;
		while (i < n) {
			long k = keys[i];
			int j = i + 1;
			while (j < n && keys[j] == k) {
				j++;
			}
			if (j - i > 1) {
				Arrays.sort(vals, i, j);
			}
			long prevVal = 0L;
			boolean first = true;
			for (int p = i; p < j; p++) {
				long v = vals[p];
				if (first || v != prevVal) {
					keys[writePos] = k;
					vals[writePos] = v;
					writePos++;
					prevVal = v;
					first = false;
				}
			}
			uniqueKeys++;
			i = j;
		}

		long[] outKeys = new long[uniqueKeys];
		int[] rowptr = new int[uniqueKeys + 1];
		long[] outEdges = (writePos == n) ? vals : Arrays.copyOf(vals, writePos);

		int keyIdx = 0;
		int p = 0;
		while (p < writePos) {
			long k = keys[p];
			outKeys[keyIdx] = k;
			rowptr[keyIdx] = p;
			while (p < writePos && keys[p] == k) {
				p++;
			}
			keyIdx++;
		}
		rowptr[uniqueKeys] = writePos;
		return new CsrTable(outKeys, rowptr, outEdges);
	}

	private static void radixSortPairs(long[] keys, long[] vals) {
		int n = keys.length;
		if (n <= 1) {
			return;
		}
		long[] tmpKeys = new long[n];
		long[] tmpVals = new long[n];
		int[] counts = new int[256];

		long[] srcK = keys;
		long[] srcV = vals;
		long[] dstK = tmpKeys;
		long[] dstV = tmpVals;

		// 7 passes cover all 56 address bits (unsigned ascending order).
		for (int pass = 0; pass < 7; pass++) {
			int shift = pass * 8;
			Arrays.fill(counts, 0);
			for (int i = 0; i < n; i++) {
				counts[(int) ((srcK[i] >>> shift) & 0xFFL)]++;
			}
			int sum = 0;
			for (int b = 0; b < 256; b++) {
				int c = counts[b];
				counts[b] = sum;
				sum += c;
			}
			for (int i = 0; i < n; i++) {
				int bucket = (int) ((srcK[i] >>> shift) & 0xFFL);
				int pos = counts[bucket]++;
				dstK[pos] = srcK[i];
				dstV[pos] = srcV[i];
			}
			long[] swapK = srcK;
			srcK = dstK;
			dstK = swapK;
			long[] swapV = srcV;
			srcV = dstV;
			dstV = swapV;
		}

		// 7 is odd, so sorted result sits in tmpKeys/tmpVals -> copy back.
		System.arraycopy(srcK, 0, keys, 0, n);
		System.arraycopy(srcV, 0, vals, 0, n);
	}

	private static long align64(long offset) {
		return (offset + 63L) & ~63L;
	}

	private static void writeCsrAtomic(Path outPath, int flags, CsrTable toCsr, CsrTable fromCsr)
		throws IOException {
		Path parent = outPath.toAbsolutePath().getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}
		String tmpName =
			outPath.getFileName().toString() + ".tmp." + ProcessHandle.current().pid() + "."
				+ Thread.currentThread().threadId();
		Path tmpPath = (parent != null) ? parent.resolve(tmpName) : Path.of(tmpName);

		long toKeysOff = HEADER_SIZE;
		long toRowptrOff = align64(toKeysOff + (long) toCsr.keys.length * 8L);
		long toEdgesOff = align64(toRowptrOff + (long) toCsr.rowptr.length * 4L);
		long fromKeysOff = align64(toEdgesOff + (long) toCsr.edges.length * 8L);
		long fromRowptrOff = align64(fromKeysOff + (long) fromCsr.keys.length * 8L);
		long fromEdgesOff = align64(fromRowptrOff + (long) fromCsr.rowptr.length * 4L);

		boolean moved = false;
		try {
			try (FileChannel ch = FileChannel.open(
				tmpPath,
				StandardOpenOption.CREATE,
				StandardOpenOption.TRUNCATE_EXISTING,
				StandardOpenOption.WRITE
			)) {
				ByteBuffer header = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
				header.put(MAGIC);
				header.putInt(VERSION);
				header.putInt(flags);
				header.putLong(toCsr.keys.length);
				header.putLong(toCsr.edges.length);
				header.putLong(fromCsr.keys.length);
				header.putLong(toKeysOff);
				header.putLong(toRowptrOff);
				header.putLong(toEdgesOff);
				header.putLong(fromKeysOff);
				header.putLong(fromRowptrOff);
				header.putLong(fromEdgesOff);
				header.position(HEADER_SIZE);
				header.flip();
				writeFully(ch, header);

				ByteBuffer ioBuf = ByteBuffer.allocate(1024 * 1024).order(ByteOrder.LITTLE_ENDIAN);
				writeLongArrayAt(ch, toKeysOff, toCsr.keys, ioBuf);
				writeIntArrayAt(ch, toRowptrOff, toCsr.rowptr, ioBuf);
				writeLongArrayAt(ch, toEdgesOff, toCsr.edges, ioBuf);
				writeLongArrayAt(ch, fromKeysOff, fromCsr.keys, ioBuf);
				writeIntArrayAt(ch, fromRowptrOff, fromCsr.rowptr, ioBuf);
				writeLongArrayAt(ch, fromEdgesOff, fromCsr.edges, ioBuf);
				long expectedEnd = fromEdgesOff + (long) fromCsr.edges.length * 8L;
				if (ch.size() < expectedEnd) {
					ch.position(expectedEnd - 1);
					writeFully(ch, ByteBuffer.wrap(new byte[] { 0 }));
				}
			}

			try {
				Files.move(
					tmpPath,
					outPath,
					StandardCopyOption.REPLACE_EXISTING,
					StandardCopyOption.ATOMIC_MOVE
				);
			}
			catch (AtomicMoveNotSupportedException ex) {
				Files.move(tmpPath, outPath, StandardCopyOption.REPLACE_EXISTING);
			}
			moved = true;
		}
		finally {
			if (!moved) {
				try {
					Files.deleteIfExists(tmpPath);
				}
				catch (IOException ignored) {
					// Best-effort cleanup.
				}
			}
		}
	}

	private static void writeLongArrayAt(FileChannel ch, long pos, long[] arr, ByteBuffer buf)
		throws IOException {
		ch.position(pos);
		buf.clear();
		for (long v : arr) {
			if (buf.remaining() < 8) {
				buf.flip();
				writeFully(ch, buf);
				buf.clear();
			}
			buf.putLong(v);
		}
		if (buf.position() > 0) {
			buf.flip();
			writeFully(ch, buf);
		}
	}

	private static void writeIntArrayAt(FileChannel ch, long pos, int[] arr, ByteBuffer buf)
		throws IOException {
		ch.position(pos);
		buf.clear();
		for (int v : arr) {
			if (buf.remaining() < 4) {
				buf.flip();
				writeFully(ch, buf);
				buf.clear();
			}
			buf.putInt(v);
		}
		if (buf.position() > 0) {
			buf.flip();
			writeFully(ch, buf);
		}
	}

	private static void writeFully(FileChannel ch, ByteBuffer buf) throws IOException {
		while (buf.hasRemaining()) {
			ch.write(buf);
		}
	}
}
