package ghidra.mcp;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.AbstractQueue;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import generic.concurrent.ConcurrentQ;
import generic.concurrent.GThreadPool;
import generic.concurrent.QCallback;
import ghidra.app.plugin.core.disassembler.CallFixupAnalyzer;
import ghidra.app.util.demangler.swift.SwiftNativeDemangler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.InjectPayloadCallfixup;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.PcodeInjectLibrary;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.util.task.TaskMonitor;

/**
 * Standalone regression test runner for all patched Ghidra 12.2 Java classes and
 * FastListingHelper hotpath methods. Executed inside Docker against real Ghidra 12.2 jars.
 */
public final class GhidraPatchRegressionTests {

	private static int passed = 0;

	public static void main(String[] args) throws Exception {
		run("M1-Java: uncertainSpanIsClamped", GhidraPatchRegressionTests::testM1UncertainSpanIsClamped);
		run("M14: overlayBlocksDoNotCollide", GhidraPatchRegressionTests::testM14OverlayBlocksDoNotCollide);
		run("L1: shortSliceClearsCompleteFlag", GhidraPatchRegressionTests::testL1ShortSliceClearsCompleteFlag);
		run("M13: concurrentMapIsComplete", GhidraPatchRegressionTests::testM13ConcurrentMapIsComplete);
		run("M13: nestedThunksAreCollected", GhidraPatchRegressionTests::testM13NestedThunksAreCollected);
		run("L2: rejectedOfferDoesNotHang", GhidraPatchRegressionTests::testL2RejectedOfferDoesNotHang);
		run("L3: swiftDemanglerEmptyOutputAndInterrupt", GhidraPatchRegressionTests::testL3SwiftDemanglerEmptyOutputAndInterrupt);
		run("L4: selectorPrefixIsNotDuplicate", GhidraPatchRegressionTests::testL4SelectorPrefixIsNotDuplicate);
		run("FastListingHelper: findUnresolvedIndirectJumps", GhidraPatchRegressionTests::testFindUnresolvedIndirectJumps);
		run("FastListingHelper: rangedExportInstructionsPageJson", GhidraPatchRegressionTests::testRangedExportInstructionsPageJson);
		System.out.println("ALL " + passed + " JAVA REGRESSION TESTS PASSED");
	}

	@FunctionalInterface
	private interface TestBody {
		void run() throws Exception;
	}

	private static void run(String name, TestBody body) throws Exception {
		body.run();
		passed++;
		System.out.println("[PASS] " + name);
	}

	private static void assertTrue(boolean cond, String msg) {
		if (!cond) {
			throw new AssertionError("Assertion failed: " + msg);
		}
	}

	private static void assertEquals(Object expected, Object actual, String msg) {
		if ((expected == null && actual != null) || (expected != null && !expected.equals(actual))) {
			throw new AssertionError(msg + " (expected=" + expected + ", actual=" + actual + ")");
		}
	}

	// ---- ARM64 encoding helpers ----
	private static int encodeAdrp(int rd, long pc, long targetPage) {
		long pageDelta = (targetPage - (pc & ~0xFFFL)) >> 12;
		int immlo = (int) (pageDelta & 0x3L);
		int immhi = (int) ((pageDelta >> 2) & 0x7FFFFL);
		return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F);
	}

	private static int encodeAdr(int rd, long pc, long target) {
		long delta = target - pc;
		int immlo = (int) (delta & 0x3L);
		int immhi = (int) ((delta >> 2) & 0x7FFFFL);
		return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F);
	}

	private static int encodeLdrUnsigned64(int rt, int rn, int byteOffset) {
		int imm12 = (byteOffset >>> 3) & 0xFFF;
		return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
	}

	private static int encodeStrRegOffset64(int rt, int rn, int rm) {
		// STR Xt, [Xn, Xm] (option=011 LSL, S=0)
		return 0xF8206800 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rt & 0x1F);
	}

	// ---- Minimal parsed CSR reader ----
	private static final class ParsedXrefs {
		final int flags;
		final long[] toKeys;
		final int[] toRowptr;
		final long[] toEdges;

		ParsedXrefs(int flags, long[] toKeys, int[] toRowptr, long[] toEdges) {
			this.flags = flags;
			this.toKeys = toKeys;
			this.toRowptr = toRowptr;
			this.toEdges = toEdges;
		}

		boolean hasEdgeTo(long maskedTarget, byte kind) {
			for (int i = 0; i < toKeys.length; i++) {
				if (toKeys[i] == maskedTarget) {
					for (int p = toRowptr[i]; p < toRowptr[i + 1]; p++) {
						byte k = (byte) ((toEdges[p] >>> 56) & 0xFFL);
						if (k == kind) {
							return true;
						}
					}
				}
			}
			return false;
		}
	}

	private static ParsedXrefs readXrefs(Path path) throws IOException {
		byte[] raw = Files.readAllBytes(path);
		ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
		int flags = bb.getInt(12);
		int toKeyCount = (int) bb.getLong(16);
		int toEdgeCount = (int) bb.getLong(24);
		int toKeysOff = (int) bb.getLong(40);
		int toRowptrOff = (int) bb.getLong(48);
		int toEdgesOff = (int) bb.getLong(56);

		long[] keys = new long[toKeyCount];
		for (int i = 0; i < toKeyCount; i++) {
			keys[i] = bb.getLong(toKeysOff + i * 8);
		}
		int[] rowptr = new int[toKeyCount + 1];
		for (int i = 0; i <= toKeyCount; i++) {
			rowptr[i] = bb.getInt(toRowptrOff + i * 4);
		}
		long[] edges = new long[toEdgeCount];
		for (int i = 0; i < toEdgeCount; i++) {
			edges[i] = bb.getLong(toEdgesOff + i * 8);
		}
		return new ParsedXrefs(flags, keys, rowptr, edges);
	}

	private static MemoryBlock mockBlock(
		AddressSpace space,
		long start,
		long size,
		boolean execute,
		boolean overlay,
		String name
	) {
		Address startAddr = space.getAddress(start);
		return (MemoryBlock) Proxy.newProxyInstance(
			MemoryBlock.class.getClassLoader(),
			new Class<?>[] { MemoryBlock.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "getStart" -> startAddr;
				case "getSize" -> size;
				case "isExecute" -> execute;
				case "isInitialized" -> true;
				case "isOverlay" -> overlay;
				case "getName" -> name;
				default -> defaultValue(method.getReturnType());
			}
		);
	}

	private static Program mockProgramForXrefs(AddressSpace defaultSpace, MemoryBlock[] blocks) {
		AddressFactory factory = (AddressFactory) Proxy.newProxyInstance(
			AddressFactory.class.getClassLoader(),
			new Class<?>[] { AddressFactory.class },
			(proxy, method, args) -> "getDefaultAddressSpace".equals(method.getName())
				? defaultSpace
				: defaultValue(method.getReturnType())
		);
		Memory memory = (Memory) Proxy.newProxyInstance(
			Memory.class.getClassLoader(),
			new Class<?>[] { Memory.class },
			(proxy, method, args) -> "getBlocks".equals(method.getName())
				? blocks
				: defaultValue(method.getReturnType())
		);
		FunctionIterator emptyFnIt = (FunctionIterator) Proxy.newProxyInstance(
			FunctionIterator.class.getClassLoader(),
			new Class<?>[] { FunctionIterator.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "hasNext" -> false;
				case "iterator" -> Collections.emptyIterator();
				default -> defaultValue(method.getReturnType());
			}
		);
		FunctionManager fm = (FunctionManager) Proxy.newProxyInstance(
			FunctionManager.class.getClassLoader(),
			new Class<?>[] { FunctionManager.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "getFunctionCount" -> 0;
				case "getFunctions" -> emptyFnIt;
				default -> defaultValue(method.getReturnType());
			}
		);
		return (Program) Proxy.newProxyInstance(
			Program.class.getClassLoader(),
			new Class<?>[] { Program.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "getAddressFactory" -> factory;
				case "getMemory" -> memory;
				case "getFunctionManager" -> fm;
				default -> defaultValue(method.getReturnType());
			}
		);
	}

	// ---- Test 1: M1-Java ----
	private static void testM1UncertainSpanIsClamped() throws Exception {
		Path dir = Files.createTempDirectory("ghidra-test-m1");
		Path bin = dir.resolve("k.mcp_mem.bin");
		Path meta = dir.resolve("k.mcp_mem.meta.json");
		Path out = dir.resolve("k.mcp_xrefs.bin");

		long codeBase = 0xFFFFFFF007000000L;
		long dataA = 0xFFFFFFF007004000L;
		long dataB = 0xFFFFFFF007008000L;

		ByteBuffer code = ByteBuffer.allocate(0x1000).order(ByteOrder.LITTLE_ENDIAN);
		// pc+0: ADRP x0, dataA
		code.putInt(0, encodeAdrp(0, codeBase, dataA));
		// pc+4: STR x1, [x0, x2]  (uncertain indexed write into dataA block)
		code.putInt(4, encodeStrRegOffset64(1, 0, 2));
		// pc+8: LDR x3, [x0, #0x10] (READ at dataA + 0x10)
		code.putInt(8, encodeLdrUnsigned64(3, 0, 0x10));
		// pc+12: ADRP x4, dataB
		code.putInt(12, encodeAdrp(4, codeBase + 12, dataB));
		// pc+16: LDR x5, [x4, #0x10] (READ at dataB + 0x10 - OUTSIDE dataA!)
		code.putInt(16, encodeLdrUnsigned64(5, 4, 0x10));

		byte[] allBytes = new byte[0x3000];
		System.arraycopy(code.array(), 0, allBytes, 0, 0x1000);
		Files.write(bin, allBytes);

		String metaJson = String.format(
			"{\"schema_version\":1,\"total_bytes\":%d,\"blocks\":["
				+ "{\"start\":\"%016x\",\"size\":4096,\"file_offset\":0,\"space_name\":\"ram\"},"
				+ "{\"start\":\"%016x\",\"size\":4096,\"file_offset\":4096,\"space_name\":\"ram\"},"
				+ "{\"start\":\"%016x\",\"size\":4096,\"file_offset\":8192,\"space_name\":\"ram\"}"
				+ "]}",
			allBytes.length, codeBase, dataA, dataB
		);
		Files.writeString(meta, metaJson, StandardCharsets.UTF_8);

		GenericAddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		Program prog = mockProgramForXrefs(ram, new MemoryBlock[] {
			mockBlock(ram, codeBase, 0x1000, true, false, "__text"),
			mockBlock(ram, dataA, 0x1000, false, false, "__dataA"),
			mockBlock(ram, dataB, 0x1000, false, false, "__dataB")
		});

		Arm64ParallelConstRefEngine.buildXrefCache(
			prog, bin.toString(), meta.toString(), out.toString(), 1, TaskMonitor.DUMMY
		);
		ParsedXrefs xrefs = readXrefs(out);

		long mask = 0x00FFFFFFFFFFFFFFL;
		assertTrue(
			xrefs.hasEdgeTo((dataA + 0x10) & mask, Arm64ParallelConstRefEngine.KIND_WRITE),
			"Expected synthetic WRITE edge inside dataA block"
		);
		assertTrue(
			xrefs.hasEdgeTo((dataB + 0x10) & mask, Arm64ParallelConstRefEngine.KIND_READ),
			"Expected READ edge to dataB"
		);
		assertTrue(
			!xrefs.hasEdgeTo((dataB + 0x10) & mask, Arm64ParallelConstRefEngine.KIND_WRITE),
			"Uncertain write span leaked into dataB outside dataA!"
		);
	}

	// ---- Test 2: M14 ----
	private static void testM14OverlayBlocksDoNotCollide() throws Exception {
		Path dir = Files.createTempDirectory("ghidra-test-m14");
		Path bin = dir.resolve("ov.mcp_mem.bin");
		Path meta = dir.resolve("ov.mcp_mem.meta.json");
		Path out = dir.resolve("ov.mcp_xrefs.bin");

		// Base block at 0x1000: ADR x0, 0x3000
		ByteBuffer baseCode = ByteBuffer.allocate(0x1000).order(ByteOrder.LITTLE_ENDIAN);
		baseCode.putInt(0, encodeAdr(0, 0x1000L, 0x3000L));
		// Overlay block at overlay_sec::00001000: ADR x0, 0x4000
		ByteBuffer overlayCode = ByteBuffer.allocate(0x1000).order(ByteOrder.LITTLE_ENDIAN);
		overlayCode.putInt(0, encodeAdr(0, 0x1000L, 0x4000L));

		byte[] allBytes = new byte[0x4000];
		System.arraycopy(baseCode.array(), 0, allBytes, 0, 0x1000);
		System.arraycopy(overlayCode.array(), 0, allBytes, 0x1000, 0x1000);
		Files.write(bin, allBytes);

		String metaJson = "{\"schema_version\":1,\"total_bytes\":16384,\"blocks\":["
			+ "{\"start\":\"00001000\",\"size\":4096,\"file_offset\":0,\"space_name\":\"ram\"},"
			+ "{\"start\":\"overlay_sec::00001000\",\"size\":4096,\"file_offset\":4096,\"space_name\":\"overlay_sec\"},"
			+ "{\"start\":\"00003000\",\"size\":4096,\"file_offset\":8192,\"space_name\":\"ram\"},"
			+ "{\"start\":\"00004000\",\"size\":4096,\"file_offset\":12288,\"space_name\":\"ram\"}"
			+ "]}";
		Files.writeString(meta, metaJson, StandardCharsets.UTF_8);

		GenericAddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		GenericAddressSpace ovSpace = new GenericAddressSpace("overlay_sec", 64, AddressSpace.TYPE_RAM, 1);
		// Put overlay block AFTER base block in program.getMemory().getBlocks() to reproduce collision!
		Program prog = mockProgramForXrefs(ram, new MemoryBlock[] {
			mockBlock(ram, 0x1000L, 0x1000, true, false, "__text"),
			mockBlock(ovSpace, 0x1000L, 0x1000, false, true, "overlay_sec"),
			mockBlock(ram, 0x3000L, 0x1000, false, false, "__data1"),
			mockBlock(ram, 0x4000L, 0x1000, false, false, "__data2")
		});

		Arm64ParallelConstRefEngine.buildXrefCache(
			prog, bin.toString(), meta.toString(), out.toString(), 1, TaskMonitor.DUMMY
		);
		ParsedXrefs xrefs = readXrefs(out);

		assertTrue(
			xrefs.hasEdgeTo(0x3000L, Arm64ParallelConstRefEngine.KIND_DATA),
			"Base block edge 0x1000->0x3000 should be present"
		);
		assertTrue(
			!xrefs.hasEdgeTo(0x4000L, Arm64ParallelConstRefEngine.KIND_DATA),
			"Overlay block edge 0x1000->0x4000 must not collide into base space"
		);
	}

	// ---- Test 3: L1 ----
	private static void testL1ShortSliceClearsCompleteFlag() throws Exception {
		Path dir = Files.createTempDirectory("ghidra-test-l1");
		Path bin = dir.resolve("short.mcp_mem.bin");
		Path meta = dir.resolve("short.mcp_mem.meta.json");
		Path out = dir.resolve("short.mcp_xrefs.bin");

		// Mirror file is only 16 bytes, but metadata claims 4096 bytes!
		Files.write(bin, new byte[16]);
		String metaJson = "{\"schema_version\":1,\"total_bytes\":4096,\"blocks\":["
			+ "{\"start\":\"00001000\",\"size\":4096,\"file_offset\":0,\"space_name\":\"ram\"}"
			+ "]}";
		Files.writeString(meta, metaJson, StandardCharsets.UTF_8);

		GenericAddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		Program prog = mockProgramForXrefs(ram, new MemoryBlock[] {
			mockBlock(ram, 0x1000L, 0x1000, true, false, "__text")
		});

		Arm64ParallelConstRefEngine.buildXrefCache(
			prog, bin.toString(), meta.toString(), out.toString(), 2, TaskMonitor.DUMMY
		);
		ParsedXrefs xrefs = readXrefs(out);
		assertEquals(
			0,
			xrefs.flags & Arm64ParallelConstRefEngine.FLAG_AARCH64_COMPLETE,
			"FLAG_AARCH64_COMPLETE must be cleared when a slice is skipped/short"
		);

		// Now write full 4096 bytes and verify FLAG_AARCH64_COMPLETE IS set.
		Files.write(bin, new byte[4096]);
		Arm64ParallelConstRefEngine.buildXrefCache(
			prog, bin.toString(), meta.toString(), out.toString(), 2, TaskMonitor.DUMMY
		);
		ParsedXrefs completeXrefs = readXrefs(out);
		assertEquals(
			Arm64ParallelConstRefEngine.FLAG_AARCH64_COMPLETE,
			completeXrefs.flags & Arm64ParallelConstRefEngine.FLAG_AARCH64_COMPLETE,
			"FLAG_AARCH64_COMPLETE must be set when all slices scan cleanly"
		);
	}

	// ---- Test 4: M13 concurrent map ----
	private static void testM13ConcurrentMapIsComplete() throws Exception {
		Method getMap = CallFixupAnalyzer.class.getDeclaredMethod("getTargetFixupMap", Program.class);
		getMap.setAccessible(true);

		final int targetCount = 64;
		String[] fixupNames = new String[targetCount];
		for (int i = 0; i < targetCount; i++) {
			fixupNames[i] = "fixup_" + i;
		}
		PcodeInjectLibrary lib = new PcodeInjectLibrary((ghidra.app.plugin.processors.sleigh.SleighLanguage) null) {
			@Override
			public String[] getCallFixupNames() {
				return fixupNames;
			}

			@Override
			public InjectPayload getPayload(int type, String payloadName) {
				final String fixupKey = payloadName;
				InjectPayloadCallfixup payload = new InjectPayloadCallfixup(fixupKey) {
					@Override
					public List<String> getTargets() {
						return List.of("target_" + fixupKey);
					}
				};
				return payload;
			}
		};

		ExecutorService pool = Executors.newFixedThreadPool(2);
		try {
			for (int round = 0; round < 200; round++) {
				LanguageID langId = new LanguageID("AARCH64:LE:64:v8A:round" + round);
				CompilerSpecID specId = new CompilerSpecID("default");
				CompilerSpec spec = (CompilerSpec) Proxy.newProxyInstance(
					CompilerSpec.class.getClassLoader(),
					new Class<?>[] { CompilerSpec.class },
					(proxy, method, args) -> switch (method.getName()) {
						case "getCompilerSpecID" -> specId;
						case "getPcodeInjectLibrary" -> lib;
						default -> defaultValue(method.getReturnType());
					}
				);
				Program prog = (Program) Proxy.newProxyInstance(
					Program.class.getClassLoader(),
					new Class<?>[] { Program.class },
					(proxy, method, args) -> switch (method.getName()) {
						case "getLanguageID" -> langId;
						case "getCompilerSpec" -> spec;
						default -> defaultValue(method.getReturnType());
					}
				);
				CallFixupAnalyzer a1 = new CallFixupAnalyzer();
				CallFixupAnalyzer a2 = new CallFixupAnalyzer();
				CyclicBarrier barrier = new CyclicBarrier(2);
				Future<Map<String, String>> f1 = pool.submit(() -> {
					barrier.await(5, TimeUnit.SECONDS);
					@SuppressWarnings("unchecked")
					Map<String, String> m = (Map<String, String>) getMap.invoke(a1, prog);
					return m;
				});
				Future<Map<String, String>> f2 = pool.submit(() -> {
					barrier.await(5, TimeUnit.SECONDS);
					@SuppressWarnings("unchecked")
					Map<String, String> m = (Map<String, String>) getMap.invoke(a2, prog);
					return m;
				});
				Map<String, String> m1 = f1.get(5, TimeUnit.SECONDS);
				Map<String, String> m2 = f2.get(5, TimeUnit.SECONDS);
				assertEquals(targetCount, m1.size(), "Analyzer 1 saw partial fixup map on round " + round);
				assertEquals(targetCount, m2.size(), "Analyzer 2 saw partial fixup map on round " + round);
			}
		}
		finally {
			pool.shutdownNow();
		}
	}

	// ---- Test 5: M13 nested thunks ----
	private static void testM13NestedThunksAreCollected() throws Exception {
		Method addThunks = CallFixupAnalyzer.class.getDeclaredMethod(
			"addInThunkedFunctionsToList",
			Program.class,
			AddressSetView.class,
			Function.class,
			AddressSet.class
		);
		addThunks.setAccessible(true);

		GenericAddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		Address addrA = ram.getAddress(0x1000L);
		Address addrB = ram.getAddress(0x2000L);
		Address addrC = ram.getAddress(0x3000L);

		// Chain: A -> B -> C (plus cycle A -> B to test recursion termination)
		Function fnA = mockThunkFunc(addrA, new Address[] { addrB });
		Function fnB = mockThunkFunc(addrB, new Address[] { addrA });
		Function fnC = mockThunkFunc(addrC, new Address[] { addrB });

		Map<Address, Function> fnMap = Map.of(addrA, fnA, addrB, fnB, addrC, fnC);
		FunctionManager fm = (FunctionManager) Proxy.newProxyInstance(
			FunctionManager.class.getClassLoader(),
			new Class<?>[] { FunctionManager.class },
			(proxy, method, args) -> "getFunctionAt".equals(method.getName())
				? fnMap.get(args[0])
				: defaultValue(method.getReturnType())
		);
		Program prog = (Program) Proxy.newProxyInstance(
			Program.class.getClassLoader(),
			new Class<?>[] { Program.class },
			(proxy, method, args) -> "getFunctionManager".equals(method.getName())
				? fm
				: defaultValue(method.getReturnType())
		);

		AddressSet collected = new AddressSet();
		collected.add(addrC);
		AddressSet initialSet = new AddressSet();
		initialSet.add(addrC);

		CallFixupAnalyzer analyzer = new CallFixupAnalyzer();
		addThunks.invoke(analyzer, prog, initialSet, fnC, collected);

		assertTrue(collected.contains(addrC), "Root function C should be in set");
		assertTrue(collected.contains(addrB), "Direct thunk B should be collected");
		assertTrue(collected.contains(addrA), "Nested thunk A should be collected (M13 fix)");
	}

	private static Function mockThunkFunc(Address entry, Address[] thunkAddrs) {
		return (Function) Proxy.newProxyInstance(
			Function.class.getClassLoader(),
			new Class<?>[] { Function.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "getEntryPoint" -> entry;
				case "getFunctionThunkAddresses" -> thunkAddrs;
				default -> defaultValue(method.getReturnType());
			}
		);
	}

	// ---- Test 6: L2 ConcurrentQ ----
	private static void testL2RejectedOfferDoesNotHang() throws Exception {
		// Part A: Queue always rejects offer when empty -> must throw IllegalStateException, not hang.
		Queue<Integer> rejectingQueue = new AbstractQueue<>() {
			@Override
			public boolean offer(Integer e) {
				return false;
			}

			@Override
			public Integer poll() {
				return null;
			}

			@Override
			public Integer peek() {
				return null;
			}

			@Override
			public Iterator<Integer> iterator() {
				return Collections.emptyIterator();
			}

			@Override
			public int size() {
				return 0;
			}
		};
		QCallback<Integer, Integer> cb = (item, monitor) -> item;
		ConcurrentQ<Integer, Integer> q1 = new ConcurrentQ<>(
			cb, rejectingQueue, GThreadPool.getPrivateThreadPool("test-l2-reject"), null, true, 1, false
		);
		try {
			boolean threw = false;
			try {
				q1.offer(List.of(1, 2).iterator());
			}
			catch (IllegalStateException expected) {
				threw = true;
			}
			assertTrue(threw, "Expected IllegalStateException when queue rejects with no in-progress tasks");
			assertTrue(q1.waitUntilDone(5, TimeUnit.SECONDS), "waitUntilDone must not hang after rejected offer");
		}
		finally {
			q1.dispose();
		}

		// Part B: Bounded queue (capacity 1) with 4 items -> retries offer and processes all 4.
		AtomicInteger processed = new AtomicInteger();
		QCallback<Integer, Integer> slowCb = (item, monitor) -> {
			Thread.sleep(20);
			processed.incrementAndGet();
			return item * 2;
		};
		ConcurrentQ<Integer, Integer> q2 = new ConcurrentQ<>(
			slowCb, new ArrayBlockingQueue<>(1), GThreadPool.getPrivateThreadPool("test-l2-bounded"),
			null, true, 1, false
		);
		try {
			q2.offer(List.of(1, 2, 3, 4).iterator());
			assertTrue(q2.waitUntilDone(5, TimeUnit.SECONDS), "Bounded offer should complete within 5s");
			assertEquals(4, processed.get(), "All 4 items should be processed");
		}
		finally {
			q2.dispose();
		}
	}

	// ---- Test 7: L3 SwiftNativeDemangler ----
	private static void testL3SwiftDemanglerEmptyOutputAndInterrupt() throws Exception {
		// Create a stub script that exits 0 on --version and prints nothing on demangle.
		Path stub = Files.createTempFile("swift-demangle-stub-", ".sh");
		Files.writeString(stub, "#!/bin/sh\nexit 0\n", StandardCharsets.UTF_8);
		Files.setPosixFilePermissions(stub, PosixFilePermissions.fromString("rwxr-xr-x"));

		// Test empty preloaded output throws IOException (NOT NullPointerException).
		SwiftNativeDemangler.preload(Map.of("$sEmptyTest", ""));
		try {
			// Instantiate via Unsafe or reflection? Wait: let's check if /opt/swift/usr/bin/swift-demangle exists
			// or construct with preloaded path. In ghidra-mcp Docker image, GHIDRA_SWIFT_DEMANGLER is set!
			SwiftNativeDemangler demangler = new SwiftNativeDemangler();
			boolean gotIoe = false;
			try {
				demangler.demangle("$sEmptyTest");
			}
			catch (IOException expected) {
				gotIoe = true;
			}
			catch (NullPointerException npe) {
				throw new AssertionError("Empty output threw NullPointerException instead of IOException", npe);
			}
			assertTrue(gotIoe, "Expected IOException for empty demangler output");
		}
		finally {
			SwiftNativeDemangler.forget(List.of("$sEmptyTest"));
			Files.deleteIfExists(stub);
		}

		// Test interrupt flag is restored when constructor is interrupted.
		AtomicBoolean interruptPreserved = new AtomicBoolean(false);
		Thread t = new Thread(() -> {
			Thread.currentThread().interrupt();
			try {
				new SwiftNativeDemangler();
			}
			catch (IOException expected) {
				interruptPreserved.set(Thread.currentThread().isInterrupted());
			}
		});
		t.start();
		t.join(5000);
		assertTrue(!t.isAlive(), "Interrupt test thread should finish promptly");
		assertTrue(interruptPreserved.get(), "InterruptedException in constructor must restore interrupt flag");
	}

	// ---- Test 8: L4 Arm64ObjcParallelResolver ----
	private static void testL4SelectorPrefixIsNotDuplicate() {
		assertTrue(
			!Arm64ObjcParallelResolver.hasSelectorComment("objc_msgSend: initWithFrame:", "init"),
			"Prefix selector 'init' must not match 'initWithFrame:'"
		);
		assertTrue(
			Arm64ObjcParallelResolver.hasSelectorComment(
				"objc_msgSend: initWithFrame: | objc_msgSend: init", "init"
			),
			"Exact selector 'init' in pipe-delimited comment must match"
		);
		assertTrue(
			Arm64ObjcParallelResolver.hasSelectorComment("objc_msgSend: init", "init"),
			"Exact single selector comment must match"
		);
		assertTrue(
			!Arm64ObjcParallelResolver.hasSelectorComment("user note | initWithFrame:", "init"),
			"Substring in non-matching segment must not match"
		);
	}

	// ---- Helpers for FastListingHelper tests ----
	private static Instruction mockInsn(
		Address addr,
		String mnemonic,
		String[] operands,
		int length,
		FlowType flowType,
		Address[] flows
	) {
		return (Instruction) Proxy.newProxyInstance(
			Instruction.class.getClassLoader(),
			new Class<?>[] { Instruction.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "getAddress" -> addr;
				case "getMnemonicString" -> mnemonic;
				case "getNumOperands" -> operands.length;
				case "getDefaultOperandRepresentation" -> operands[(Integer) args[0]];
				case "getLength" -> length;
				case "getFlowType" -> flowType;
				case "getFlows" -> flows;
				case "toString" -> operands.length == 0
					? mnemonic
					: mnemonic + " " + String.join(",", operands);
				default -> defaultValue(method.getReturnType());
			}
		);
	}

	private static InstructionIterator mockInsnIter(List<Instruction> items) {
		Iterator<Instruction> it = items.iterator();
		return (InstructionIterator) Proxy.newProxyInstance(
			InstructionIterator.class.getClassLoader(),
			new Class<?>[] { InstructionIterator.class },
			(proxy, method, args) -> switch (method.getName()) {
				case "hasNext" -> it.hasNext();
				case "next" -> it.next();
				case "iterator" -> it;
				default -> defaultValue(method.getReturnType());
			}
		);
	}

	// ---- Test 9: FastListingHelper.findUnresolvedIndirectJumps ----
	private static void testFindUnresolvedIndirectJumps() {
		GenericAddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		List<Instruction> insns = List.of(
			mockInsn(ram.getAddress(0x1000L), "nop", new String[0], 4, RefType.FALL_THROUGH, new Address[0]),
			mockInsn(ram.getAddress(0x1004L), "b", new String[] { "0x2000" }, 4, RefType.UNCONDITIONAL_JUMP, new Address[] { ram.getAddress(0x2000L) }),
			mockInsn(ram.getAddress(0x1008L), "br", new String[] { "x8" }, 4, RefType.COMPUTED_JUMP, new Address[] { ram.getAddress(0x2000L) }),
			mockInsn(ram.getAddress(0x100cL), "br", new String[] { "x9" }, 4, RefType.COMPUTED_JUMP, new Address[0]),
			mockInsn(ram.getAddress(0x100cL), "br", new String[] { "x9" }, 4, RefType.COMPUTED_JUMP, new Address[0]),
			mockInsn(ram.getAddress(0x1010L), "br", new String[] { "x10" }, 4, RefType.COMPUTED_JUMP, new Address[] { null })
		);

		Listing listing = (Listing) Proxy.newProxyInstance(
			Listing.class.getClassLoader(),
			new Class<?>[] { Listing.class },
			(proxy, method, args) -> "getInstructions".equals(method.getName())
				? mockInsnIter(insns)
				: defaultValue(method.getReturnType())
		);
		Program prog = (Program) Proxy.newProxyInstance(
			Program.class.getClassLoader(),
			new Class<?>[] { Program.class },
			(proxy, method, args) -> "getListing".equals(method.getName())
				? listing
				: defaultValue(method.getReturnType())
		);
		AddressSet body = new AddressSet(ram.getAddress(0x1000L), ram.getAddress(0x1013L));
		Function fn = (Function) Proxy.newProxyInstance(
			Function.class.getClassLoader(),
			new Class<?>[] { Function.class },
			(proxy, method, args) -> "getBody".equals(method.getName())
				? body
				: defaultValue(method.getReturnType())
		);

		String[] full = FastListingHelper.findUnresolvedIndirectJumps(prog, fn, 100, -1L);
		assertEquals(
			Arrays.asList("0", "0000100c", "00001010"),
			Arrays.asList(full),
			"Full scan should return deduplicated unresolved computed jumps"
		);

		String[] capped = FastListingHelper.findUnresolvedIndirectJumps(prog, fn, 4, -1L);
		assertEquals(
			Arrays.asList("1", "0000100c"),
			Arrays.asList(capped),
			"Max-scan cap should set truncation flag [0]='1'"
		);

		String[] expired = FastListingHelper.findUnresolvedIndirectJumps(prog, fn, 100, 0L);
		assertEquals(
			List.of("1"),
			Arrays.asList(expired),
			"Zero budget should truncate immediately"
		);
	}

	// ---- Test 10: FastListingHelper ranged exportInstructionsPageJson ----
	private static void testRangedExportInstructionsPageJson() {
		GenericAddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		List<Instruction> all = List.of(
			mockInsn(ram.getAddress(0x1000L), "mov", new String[] { "x0", "x1" }, 4, RefType.FALL_THROUGH, new Address[0]),
			mockInsn(ram.getAddress(0x1004L), "add", new String[] { "x0", "x0", "#1" }, 4, RefType.FALL_THROUGH, new Address[0]),
			mockInsn(ram.getAddress(0x1008L), "sub", new String[] { "x0", "x0", "#1" }, 4, RefType.FALL_THROUGH, new Address[0]),
			mockInsn(ram.getAddress(0x100cL), "ret", new String[0], 4, RefType.TERMINATOR, new Address[0])
		);

		Listing listing = (Listing) Proxy.newProxyInstance(
			Listing.class.getClassLoader(),
			new Class<?>[] { Listing.class },
			(proxy, method, args) -> {
				if (!"getInstructions".equals(method.getName())) {
					return defaultValue(method.getReturnType());
				}
				if (args.length == 2 && args[0] instanceof AddressSetView view) {
					List<Instruction> filtered = new ArrayList<>();
					for (Instruction insn : all) {
						if (view.contains(insn.getAddress())) {
							filtered.add(insn);
						}
					}
					return mockInsnIter(filtered);
				}
				if (args.length == 2 && args[0] instanceof Address start) {
					List<Instruction> filtered = new ArrayList<>();
					for (Instruction insn : all) {
						if (insn.getAddress().compareTo(start) >= 0) {
							filtered.add(insn);
						}
					}
					return mockInsnIter(filtered);
				}
				return mockInsnIter(all);
			}
		);
		Program prog = (Program) Proxy.newProxyInstance(
			Program.class.getClassLoader(),
			new Class<?>[] { Program.class },
			(proxy, method, args) -> "getListing".equals(method.getName())
				? listing
				: defaultValue(method.getReturnType())
		);

		String json1 = FastListingHelper.exportInstructionsPageJson(
			prog, ram.getAddress(0x1004L), ram.getAddress(0x1008L), 0, 10
		);
		assertTrue(json1.contains("\"effective_address\":\"00001004\""), "Ranged effective_address mismatch: " + json1);
		assertTrue(json1.contains("\"exact_start\":true"), "Ranged exact_start mismatch: " + json1);
		assertTrue(json1.contains("\"skipped_bytes\":0"), "Ranged skipped_bytes mismatch: " + json1);
		assertTrue(json1.contains("\"00001004\"") && json1.contains("\"00001008\""), "Ranged items missing: " + json1);
		assertTrue(!json1.contains("\"00001000\"") && !json1.contains("\"0000100c\""), "Out-of-range items leaked: " + json1);
		assertTrue(json1.contains("\"next_address\":null"), "Ranged next_address should be null: " + json1);

		// Mid-instruction start 0x1002..0x1008
		String jsonMid = FastListingHelper.exportInstructionsPageJson(
			prog, ram.getAddress(0x1002L), ram.getAddress(0x1008L), 0, 10
		);
		assertTrue(jsonMid.contains("\"effective_address\":\"00001004\""), "Mid-start effective mismatch: " + jsonMid);
		assertTrue(jsonMid.contains("\"exact_start\":false"), "Mid-start exact_start mismatch: " + jsonMid);
		assertTrue(jsonMid.contains("\"skipped_bytes\":2"), "Mid-start skipped_bytes mismatch: " + jsonMid);

		// Paged within range: offset=1, limit=1 over 0x1000..0x100c
		String jsonPaged = FastListingHelper.exportInstructionsPageJson(
			prog, ram.getAddress(0x1000L), ram.getAddress(0x100cL), 1, 1
		);
		assertTrue(jsonPaged.contains("\"00001004\"") && !jsonPaged.contains("\"00001008\",\"mnemonic\""), "Paged item mismatch: " + jsonPaged);
		assertTrue(jsonPaged.contains("\"next_address\":\"00001008\""), "Paged next_address mismatch: " + jsonPaged);

		// Reversed range: empty
		String jsonEmpty = FastListingHelper.exportInstructionsPageJson(
			prog, ram.getAddress(0x1008L), ram.getAddress(0x1004L), 0, 10
		);
		assertTrue(jsonEmpty.contains("\"instructions\":[]"), "Reversed range must be empty: " + jsonEmpty);
		assertTrue(jsonEmpty.contains("\"exact_start\":false"), "Reversed range exact_start mismatch: " + jsonEmpty);
	}

	private static Object defaultValue(Class<?> retType) {
		if (retType == boolean.class) {
			return false;
		}
		if (retType == int.class) {
			return 0;
		}
		if (retType == long.class) {
			return 0L;
		}
		return null;
	}
}
