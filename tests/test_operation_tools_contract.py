import pytest

from ghidra_mcp.registry import ToolRegistry


class FakeAddress(str):
    def add(self, offset):
        return FakeAddress(f"{int(self, 16) + offset:08x}")


class FakeBlock:
    def getStart(self):
        return FakeAddress("00400000")

    def getSize(self):
        return 6

    def isInitialized(self):
        return True


class FakeMemory:
    def getBlocks(self):
        return [FakeBlock()]


class FakeDataType:
    def __str__(self):
        return "dword"

    def getName(self):
        return "dword"

    def getPathName(self):
        return "/dword"

    def getLength(self):
        return 4

    def getDescription(self):
        return "32-bit"


class FakeDataTypeManager:
    def getDataType(self, path):
        return FakeDataType() if path == "/dword" else None


class FakeTag:
    def getName(self):
        return "reviewed"

    def getComment(self):
        return ""


class FakeFunction:
    def addTag(self, name):
        return name == "reviewed"

    def removeTag(self, name):
        return None

    def getTags(self):
        return [FakeTag()]


class FakeBookmark:
    pass


class FakeBookmarkManager:
    def __init__(self):
        self.current = None

    def setBookmark(self, address, kind, category, text):
        self.current = (address, kind, category, text)
        return FakeBookmark()

    def getBookmark(self, address, kind, category):
        return FakeBookmark()

    def removeBookmark(self, bookmark):
        self.current = None


class FakeListing:
    def createData(self, address, data_type):
        return type(
            "Data",
            (),
            {
                "getAddress": lambda self: address,
                "getLength": lambda self: 4,
                "getDataType": lambda self: data_type,
            },
        )()


class FakeProgram:
    def __init__(self):
        self.events = []
        self.bookmarks = FakeBookmarkManager()
        self.undo_name = None
        self.analyzed = False

    def startTransaction(self, name):
        self.events.append(("start", name))
        return 1

    def endTransaction(self, transaction_id, commit):
        self.events.append(("end", commit))
        if commit:
            self.undo_name = self.events[-2][1]
        else:
            self.analyzed = False

    def canUndo(self):
        return self.undo_name is not None

    def getUndoName(self):
        return self.undo_name or ""

    def undo(self):
        self.events.append(("undo", self.undo_name))
        self.undo_name = None
        self.analyzed = False

    def getMemory(self):
        return FakeMemory()

    def getFunctionManager(self):
        return type("FM", (), {"getFunctionCount": lambda self: 3})()

    def getDataTypeManager(self):
        return FakeDataTypeManager()

    def getListing(self):
        return FakeListing()

    def getBookmarkManager(self):
        return self.bookmarks


class FakeAPI:
    def __init__(self):
        self.program = FakeProgram()
        self.analyzed = False

    def getCurrentProgram(self):
        return self.program

    def getBytes(self, address, length):
        return b"AABBAA"[:length]

    def toAddr(self, address):
        return FakeAddress(address) if address.startswith("004") else None

    def getFunctionContaining(self, address):
        return FakeFunction()

    def analyzeAll(self, program):
        self.analyzed = True
        program.analyzed = True


class FakeWorkspace:
    def __init__(self, *, fail_save=False, fail_analysis=False):
        self.api = FakeAPI()
        self.saved = []
        self.fail_save = fail_save
        self.fail_analysis = fail_analysis

    def get(self, program_id):
        return self.api

    def save(self, program_id):
        self.saved.append(program_id)
        if self.fail_save:
            raise RuntimeError("disk unavailable")

    def analyze(self, program_id):
        self.api.analyzeAll(self.api.getCurrentProgram())
        if self.fail_analysis:
            raise TimeoutError("analysis timed out")


class FakeJobs:
    def __init__(self):
        self.created = []

    def create_and_submit(self, program_id, submit, plan=None):
        self.created.append(program_id)
        job = self._payload(program_id)
        submit("job-1")
        return job

    @staticmethod
    def _payload(program_id):
        return {
            "analysis_job_id": "job-1",
            "program_id": program_id,
            "status": "queued",
            "created_at": "now",
            "started_at": None,
            "finished_at": None,
            "cancel_reason": None,
            "error": None,
            "log_tail": None,
            "profile": None,
        }

    def get(self, job_id):
        payload = self._payload("p")
        payload["analysis_job_id"] = job_id
        payload["status"] = "running"
        return payload

    status = get

    def cancel(self, job_id):
        payload = self.get(job_id)
        payload["status"] = "cancelling"
        payload["cancel_reason"] = "client_requested"
        return payload


def _register(registry, workspace, jobs=None, submitted=None):
    from ghidra_mcp.tools.operations import register_operation_tools

    jobs = jobs or FakeJobs()
    submitted = submitted if submitted is not None else []
    register_operation_tools(registry, workspace, jobs, submitted.append)
    return jobs, submitted


def test_operation_tools_search_analyze_and_commit_mutations():
    workspace = FakeWorkspace()
    registry = ToolRegistry(max_default_tools=None)
    jobs, submitted = _register(registry, workspace)
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    assert list(tools) == [
        "memory_search",
        "analysis_start",
        "analysis_status",
        "analysis_cancel",
        "data_type_get",
        "data_type_apply",
        "function_tag_update",
        "bookmark_set",
        "analyzers_list",
        "analyzer_run",
    ]
    from ghidra_mcp.tools import operations

    assert tools["memory_search"]("p", "4242") == {
        "matches": ["00400002"],
        "hits": [{"address": "00400002", "function": None, "entry_point": None}],
        "bytes_scanned": 6,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": None,
        "next_start_address": None,
    }
    started = tools["analysis_start"]("p")
    assert started["analysis_job_id"] == "job-1"
    assert tools["analysis_status"]("job-1")["status"] == "running"
    assert tools["analysis_cancel"]("job-1")["status"] == "cancelling"
    assert jobs.created[0] == "p"
    assert submitted == ["job-1"]
    assert tools["data_type_get"]("p", "/dword")["length"] == 4
    assert tools["data_type_apply"]("p", "00400000", "/dword")["data_type"] == "dword"
    assert (
        tools["function_tag_update"]("p", "00400000", "add", "reviewed")["tags"][0]["name"]
        == "reviewed"
    )
    assert (
        tools["bookmark_set"]("p", "00400000", "Analysis", "Review", "inspect")["comment"]
        == "inspect"
    )
    assert all(
        event == ("end", True) for event in workspace.api.program.events if event[0] == "end"
    )
    assert workspace.saved == ["p"] * 3


def test_operation_tools_reject_unbounded_or_ambiguous_inputs():
    registry = ToolRegistry(max_default_tools=None)
    _register(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}
    with pytest.raises(ValueError, match="十六进制"):
        tools["memory_search"]("p", "xyz")
    with pytest.raises(ValueError, match="action"):
        tools["function_tag_update"]("p", "00400000", "toggle", "reviewed")


def test_operation_write_rolls_back_when_persistence_fails():
    workspace = FakeWorkspace(fail_save=True)
    registry = ToolRegistry(max_default_tools=None)
    _register(registry, workspace)
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    with pytest.raises(RuntimeError, match="disk unavailable"):
        tools["data_type_apply"]("p", "00400000", "/dword")

    assert workspace.api.program.events[-1] == ("undo", "Apply data type")
    assert workspace.saved == ["p"]


def test_memory_search_reports_scan_limit_truncation_and_resumes_across_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import operations

    class PagedAPI(FakeAPI):
        data = b"AABBAA"

        def getBytes(self, address, length):
            offset = int(str(address), 16) - 0x00400000
            return self.data[offset : offset + length]

    workspace = FakeWorkspace()
    workspace.api = PagedAPI()
    monkeypatch.setattr(operations, "_MEMORY_SEARCH_SCAN_LIMIT", 3)
    registry = ToolRegistry(max_default_tools=None)
    _register(registry, workspace)
    search = {tool.name: tool.handler for tool in registry.enabled_tools()}["memory_search"]

    first = search("p", "4242")
    assert first == {
        "matches": [],
        "hits": [],
        "bytes_scanned": 3,
        "truncated": True,
        "truncated_reason": "scan_limit",
        "scan_truncated": True,
        "incomplete": True,
        "resume_start_address": "00400002",
        "scan_limit_bytes": 3,
        "total_bytes": 6,
        "next_address": "00400002",
        "next_start_address": "00400002",
    }

    second = search("p", "4242", start_address=first["next_address"])
    assert second == {
        "matches": ["00400002"],
        "hits": [{"address": "00400002", "function": None, "entry_point": None}],
        "bytes_scanned": 3,
        "truncated": True,
        "truncated_reason": "scan_limit",
        "scan_truncated": True,
        "incomplete": True,
        "resume_start_address": "00400004",
        "scan_limit_bytes": 3,
        "total_bytes": 6,
        "next_address": "00400004",
        "next_start_address": "00400004",
    }

    third = search("p", "4242", start_address=second["next_address"])
    assert third == {
        "matches": [],
        "hits": [],
        "bytes_scanned": 2,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": 3,
        "total_bytes": 6,
        "next_address": None,
        "next_start_address": None,
    }


def test_memory_search_reports_max_results_truncation_and_resumes() -> None:
    from ghidra_mcp.tools import operations

    class MultiMatchAPI(FakeAPI):
        data = b"AABBAA"

        def getBytes(self, address, length):
            offset = int(str(address), 16) - 0x00400000
            return self.data[offset : offset + length]

    workspace = FakeWorkspace()
    workspace.api = MultiMatchAPI()
    registry = ToolRegistry(max_default_tools=None)
    _register(registry, workspace)
    search = {tool.name: tool.handler for tool in registry.enabled_tools()}["memory_search"]

    first = search("p", "4141", max_results=1)
    assert first == {
        "matches": ["00400000"],
        "hits": [{"address": "00400000", "function": None, "entry_point": None}],
        "bytes_scanned": 1,
        "truncated": True,
        "truncated_reason": "max_results",
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": "00400001",
        "next_start_address": "00400001",
    }

    second = search("p", "4141", max_results=1, start_address=first["next_address"])
    assert second == {
        "matches": ["00400004"],
        "hits": [{"address": "00400004", "function": None, "entry_point": None}],
        "bytes_scanned": 4,
        "truncated": True,
        "truncated_reason": "max_results",
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": "00400005",
        "next_start_address": "00400005",
    }

    third = search("p", "4141", max_results=1, start_address=second["next_address"])
    assert third == {
        "matches": [],
        "hits": [],
        "bytes_scanned": 1,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": None,
        "next_start_address": None,
    }


def test_memory_search_reports_total_bytes_across_blocks_and_block_boundary_scan_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import operations

    class SizedBlock:
        def __init__(self, start: str, size: int, *, initialized: bool = True) -> None:
            self._start = FakeAddress(start)
            self._size = size
            self._initialized = initialized

        def getStart(self):
            return self._start

        def getSize(self):
            return self._size

        def isInitialized(self):
            return self._initialized

    class MultiBlockAPI(FakeAPI):
        def __init__(self) -> None:
            super().__init__()
            blocks = [
                SizedBlock("00400000", 4),
                SizedBlock("00401000", 100, initialized=False),
                SizedBlock("00402000", 3),
            ]
            self.program.getMemory = lambda: type("M", (), {"getBlocks": lambda _s: blocks})()
            self.regions = {0x00400000: b"ABCD", 0x00402000: b"XYZ"}

        def getBytes(self, address, length):
            value = int(str(address), 16)
            for base, raw in self.regions.items():
                if base <= value < base + len(raw):
                    offset = value - base
                    return raw[offset : offset + length]
            raise AssertionError(f"unexpected address {address}")

    workspace = FakeWorkspace()
    workspace.api = MultiBlockAPI()
    monkeypatch.setattr(operations, "_MEMORY_SEARCH_SCAN_LIMIT", 4)
    registry = ToolRegistry(max_default_tools=None)
    _register(registry, workspace)
    search = {tool.name: tool.handler for tool in registry.enabled_tools()}["memory_search"]

    first = search("p", "5a")
    assert first == {
        "matches": [],
        "hits": [],
        "bytes_scanned": 4,
        "truncated": True,
        "truncated_reason": "scan_limit",
        "scan_truncated": True,
        "incomplete": True,
        "resume_start_address": "00402000",
        "scan_limit_bytes": 4,
        "total_bytes": 7,
        "next_address": "00402000",
        "next_start_address": "00402000",
    }

    # Final byte match hitting max_results=1 at end of last block is not truncated.
    second = search("p", "5a", max_results=1, start_address=first["next_address"])
    assert second == {
        "matches": ["00402002"],
        "hits": [{"address": "00402002", "function": None, "entry_point": None}],
        "bytes_scanned": 3,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": 4,
        "total_bytes": 7,
        "next_address": None,
        "next_start_address": None,
    }


def _make_wildcard_mirror(tmp_path, start_hex: str, payload: bytes):
    import json

    from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror

    bin_path = tmp_path / "wc.mcp_mem.bin"
    meta_path = tmp_path / "wc.mcp_mem.meta.json"
    bin_path.write_bytes(payload)
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": len(payload),
                "blocks": [{"start": start_hex, "size": len(payload), "file_offset": 0}],
            }
        ),
        encoding="utf-8",
    )
    return MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text=start_hex, size=len(payload), file_offset=0),),
        len(payload),
    )


def test_memory_search_wildcard_patterns_across_all_backends(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.tools import operations
    from ghidra_mcp.tools.navigation import ToolInputError

    # Layout (base 0x00400000, length 20):
    # 0x00..0x02: 19 97 92           (no leading byte -> "?? 19 97 92" must NOT match at 0x00)
    # 0x03..0x06: aa 19 97 92        (matches "?? 19 97 92" at 0x03)
    # 0x07..0x0a: 90 11 22 91        (matches "90 ?? ?? 91" at 0x07)
    # 0x0b..0x0e: 90 33 44 92        (mismatch on last byte)
    # 0x0f..0x11: bb 5a cc           (matches "?? 5a ??" at 0x0f, "bb 5a ??" at 0x0f)
    # 0x12..0x13: bb 5a              (no trailing byte -> "bb 5a ??" must NOT match at 0x12)
    payload = bytes.fromhex("199792 aa199792 90112291 90334492 bb5acc bb5a")
    assert len(payload) == 20

    class WildcardBlock:
        def getStart(self):
            return FakeAddress("00400000")

        def getSize(self):
            return len(payload)

        def isInitialized(self):
            return True

    class WildcardAPI(FakeAPI):
        def __init__(self) -> None:
            super().__init__()
            self.program.getMemory = lambda: type(
                "M", (), {"getBlocks": lambda _s: [WildcardBlock()]}
            )()

        def getBytes(self, address, length):
            offset = int(str(address), 16) - 0x00400000
            return payload[offset : offset + length]

    mirror = _make_wildcard_mirror(tmp_path, "00400000", payload)
    try:
        # 1) existing_mirror (search_bytes_in_mirror), 2) get_memory_mirror,
        # 3) cached_artifact, 4) chunked Ghidra fallback (chunk_size=5 forces boundary splits)
        class ExistingMirrorWS(FakeWorkspace):
            def __init__(self) -> None:
                super().__init__()
                self.api = WildcardAPI()

            def get_existing_memory_mirror(self, _pid: str):
                return mirror

        class BuiltMirrorWS(FakeWorkspace):
            def __init__(self) -> None:
                super().__init__()
                self.api = WildcardAPI()

            def get_memory_mirror(self, _pid: str, _api, _blocks, _fn):
                return mirror

        class CachedBytesWS(FakeWorkspace):
            def __init__(self) -> None:
                super().__init__()
                self.api = WildcardAPI()
                self._cache: dict[tuple[str, str], object] = {}

            def cached_artifact(self, pid: str, key: str, loader):
                if (pid, key) not in self._cache:
                    self._cache[(pid, key)] = loader()
                return self._cache[(pid, key)]

        class FallbackWS(FakeWorkspace):
            def __init__(self) -> None:
                super().__init__()
                self.api = WildcardAPI()

        monkeypatch.setattr(operations, "_MEMORY_SEARCH_CHUNK_SIZE", 5)

        for ws in (ExistingMirrorWS(), BuiltMirrorWS(), CachedBytesWS(), FallbackWS()):
            registry = ToolRegistry(max_default_tools=None)
            _register(registry, ws)
            search = {t.name: t.handler for t in registry.enabled_tools()}["memory_search"]

            # Leading wildcard (with and without spaces)
            assert search("p", "?? 19 97 92")["matches"] == ["00400003"]
            assert search("p", "??199792")["matches"] == ["00400003"]
            # Middle wildcards
            assert search("p", "90 ?? ?? 91")["matches"] == ["00400007"]
            assert search("p", "90????91")["matches"] == ["00400007"]
            # Trailing wildcard (does not match truncated tail at 0x12)
            assert search("p", "bb 5a ??")["matches"] == ["0040000f"]
            # Surrounding wildcards (single fixed byte anchor)
            assert search("p", "?? 5a ??")["matches"] == ["0040000f"]
            # Exact bytes fast path unchanged
            assert search("p", "19 97 92")["matches"] == ["00400000", "00400004"]

            # Nibble wildcard matches across all backends
            assert search("p", "?a 19")["matches"] == ["00400003"]

            # All-wildcard & malformed patterns rejected with ToolInputError
            with pytest.raises(ToolInputError, match="通配符"):
                search("p", "?? ??")
            with pytest.raises(ToolInputError, match="通配符"):
                search("p", "??")
            with pytest.raises(ToolInputError, match="十六进制"):
                search("p", "?? 1")
    finally:
        mirror.close()


def test_memory_search_wildcard_pagination_with_next_address(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.tools import operations

    # Two matches for "90 ?? 91" at 0x00 and 0x05 (straddling scan_limit=6 boundary!)
    payload = bytes.fromhex("90 aa 91 00 00 90 bb 91 00")

    class PagedBlock:
        def getStart(self):
            return FakeAddress("00400000")

        def getSize(self):
            return len(payload)

        def isInitialized(self):
            return True

    class PagedAPI(FakeAPI):
        def __init__(self) -> None:
            super().__init__()
            self.program.getMemory = lambda: type(
                "M", (), {"getBlocks": lambda _s: [PagedBlock()]}
            )()

        def getBytes(self, address, length):
            offset = int(str(address), 16) - 0x00400000
            return payload[offset : offset + length]

    mirror = _make_wildcard_mirror(tmp_path, "00400000", payload)
    try:
        class MirrorWS(FakeWorkspace):
            def __init__(self) -> None:
                super().__init__()
                self.api = PagedAPI()

            def get_existing_memory_mirror(self, _pid: str):
                return mirror

        class FallbackWS(FakeWorkspace):
            def __init__(self) -> None:
                super().__init__()
                self.api = PagedAPI()

        for ws in (MirrorWS(), FallbackWS()):
            registry = ToolRegistry(max_default_tools=None)
            _register(registry, ws)
            search = {t.name: t.handler for t in registry.enabled_tools()}["memory_search"]

            # 1) max_results=1 pagination
            p1 = search("p", "90 ?? 91", max_results=1)
            assert p1["matches"] == ["00400000"]
            assert p1["truncated"] is True
            assert p1["truncated_reason"] == "max_results"
            assert p1["next_address"] == "00400001"

            p2 = search("p", "90 ?? 91", max_results=1, start_address=p1["next_address"])
            assert p2["matches"] == ["00400005"]
            assert p2["truncated"] is True
            assert p2["truncated_reason"] == "max_results"
            assert p2["next_address"] == "00400006"

            p3 = search("p", "90 ?? 91", max_results=1, start_address=p2["next_address"])
            assert p3["matches"] == []
            assert p3["truncated"] is False
            assert p3["next_address"] is None

            # 2) scan_limit=6 boundary pagination (second match starts at 0x05, ends at 0x07)
            monkeypatch.setattr(operations, "_MEMORY_SEARCH_SCAN_LIMIT", 6)
            s1 = search("p", "90 ?? 91")
            assert s1["matches"] == ["00400000"]
            assert s1["truncated"] is True
            assert s1["truncated_reason"] == "scan_limit"
            assert s1["next_address"] == "00400004"

            s2 = search("p", "90 ?? 91", start_address=s1["next_address"])
            assert s2["matches"] == ["00400005"]
            assert s2["truncated"] is False
            assert s2["next_address"] is None
            monkeypatch.undo()
    finally:
        mirror.close()


def test_memory_search_in_busy_bypass_raises_busy_instead_of_lockless_program_get(
    monkeypatch,
) -> None:
    from ghidra_mcp import memory_cache, server
    from ghidra_mcp.analysis_jobs import ProgramBusyError

    get_calls: list[str] = []

    class StrictNoGetWS(FakeWorkspace):
        def __init__(self, mirror: object | None) -> None:
            super().__init__()
            self._mirror = mirror

        def get_existing_memory_mirror(self, _pid: str):
            return self._mirror

        def get(self, program_id: str):
            get_calls.append(program_id)
            raise AssertionError("workspace.get() must not be called in busy bypass")

    monkeypatch.setattr(server, "in_busy_bypass", lambda: True)

    # Case 1: mirror is missing
    ws_missing = StrictNoGetWS(mirror=None)
    registry1 = ToolRegistry(max_default_tools=None)
    _register(registry1, ws_missing)
    search1 = {t.name: t.handler for t in registry1.enabled_tools()}["memory_search"]
    with pytest.raises(ProgramBusyError):
        search1("p", "90 91")
    assert get_calls == []

    # Case 2: mirror exists, but fast search returns None (e.g. unmapped start_address)
    ws_fallback = StrictNoGetWS(mirror=object())
    monkeypatch.setattr(memory_cache, "search_bytes_in_mirror", lambda *a, **kw: None)
    registry2 = ToolRegistry(max_default_tools=None)
    _register(registry2, ws_fallback)
    search2 = {t.name: t.handler for t in registry2.enabled_tools()}["memory_search"]
    with pytest.raises(ProgramBusyError):
        search2("p", "90 91", start_address="00400000")
    assert get_calls == []
