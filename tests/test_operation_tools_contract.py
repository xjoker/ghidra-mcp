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
        "bytes_scanned": 6,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": None,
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
        "bytes_scanned": 3,
        "truncated": True,
        "truncated_reason": "scan_limit",
        "scan_limit_bytes": 3,
        "total_bytes": 6,
        "next_address": "00400002",
    }

    second = search("p", "4242", start_address=first["next_address"])
    assert second == {
        "matches": ["00400002"],
        "bytes_scanned": 3,
        "truncated": True,
        "truncated_reason": "scan_limit",
        "scan_limit_bytes": 3,
        "total_bytes": 6,
        "next_address": "00400004",
    }

    third = search("p", "4242", start_address=second["next_address"])
    assert third == {
        "matches": [],
        "bytes_scanned": 2,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": 3,
        "total_bytes": 6,
        "next_address": None,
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
        "bytes_scanned": 1,
        "truncated": True,
        "truncated_reason": "max_results",
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": "00400001",
    }

    second = search("p", "4141", max_results=1, start_address=first["next_address"])
    assert second == {
        "matches": ["00400004"],
        "bytes_scanned": 4,
        "truncated": True,
        "truncated_reason": "max_results",
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": "00400005",
    }

    third = search("p", "4141", max_results=1, start_address=second["next_address"])
    assert third == {
        "matches": [],
        "bytes_scanned": 1,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": operations._MEMORY_SEARCH_SCAN_LIMIT,
        "total_bytes": 6,
        "next_address": None,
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
        "bytes_scanned": 4,
        "truncated": True,
        "truncated_reason": "scan_limit",
        "scan_limit_bytes": 4,
        "total_bytes": 7,
        "next_address": "00402000",
    }

    # Final byte match hitting max_results=1 at end of last block is not truncated.
    second = search("p", "5a", max_results=1, start_address=first["next_address"])
    assert second == {
        "matches": ["00402002"],
        "bytes_scanned": 3,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": 4,
        "total_bytes": 7,
        "next_address": None,
    }
