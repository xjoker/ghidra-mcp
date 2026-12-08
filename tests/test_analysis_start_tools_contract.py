"""analysis_start/analyzer_run/analyzers_list 与 analysis_status 进度的工具契约。"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.operations import register_operation_tools


class Workspace:
    def __init__(self) -> None:
        self.runs: list[tuple[str, str, list[str], int]] = []

    def contains(self, program_id: str) -> bool:
        return program_id == "p"

    def analyzer_names(self, program_id: str) -> list[str]:
        return ["Stack", "Objective-C Message Analyzer"]

    def analyzer_catalog(self, program_id: str):
        return [{"name": "Stack", "enabled": True, "description": "d"}]

    def get(self, program_id: str):
        function = SimpleNamespace(getEntryPoint=lambda: "1000", getBody=lambda: "b")
        return SimpleNamespace(
            toAddr=lambda text: text,
            getFunctionContaining=lambda address: None if address == "bad" else function,
        )

    def run_analyzer(self, program_id, name, functions, *, timeout_seconds):
        self.runs.append(
            (program_id, name, [f.getEntryPoint() for f in functions], timeout_seconds)
        )
        return {"analyzer": name, "functions": len(functions), "log_tail": ""}


def _tools(tmp_path: Path):
    workspace = Workspace()
    manager = AnalysisJobManager(AnalysisJobJournal(tmp_path / "j.sqlite3"), workspace)
    submitted: list[str] = []
    registry = ToolRegistry(max_default_tools=None)
    register_operation_tools(registry, workspace, manager, submitted.append)
    return {t.name: t.handler for t in registry.enabled_tools()}, manager, workspace, submitted


def test_analysis_start_defaults_to_fast_and_records_the_profile(tmp_path: Path) -> None:
    tools, manager, _, submitted = _tools(tmp_path)
    job = tools["analysis_start"]("p")
    assert job["profile"] == "fast" and job["status"] == "queued"
    assert submitted == [job["analysis_job_id"]]
    assert manager._plans[str(job["analysis_job_id"])].defers_objc_messages


def test_analysis_start_rejects_unknown_analyzers_with_close_matches(tmp_path: Path) -> None:
    tools, manager, _, submitted = _tools(tmp_path)
    with pytest.raises(ToolInputError, match="Stack"):
        tools["analysis_start"]("p", "fast", {"Stak": False})
    assert submitted == [] and manager.journal.active() is None


def test_analyzer_run_over_functions_runs_synchronously_and_dedupes(tmp_path: Path) -> None:
    tools, _, workspace, submitted = _tools(tmp_path)
    result = tools["analyzer_run"]("p", "Objective-C Message Analyzer", ["1000", "1004"], 60)
    assert result["mode"] == "functions" and result["functions"] == 1
    assert workspace.runs == [("p", "Objective-C Message Analyzer", ["1000"], 60)]
    assert submitted == []


def test_analyzer_run_without_addresses_becomes_an_analysis_job(tmp_path: Path) -> None:
    tools, manager, workspace, submitted = _tools(tmp_path)
    result = tools["analyzer_run"]("p", "Stack")
    assert result["mode"] == "program" and result["profile"] == "analyzer:Stack"
    assert submitted == [result["analysis_job_id"]] and workspace.runs == []
    assert manager._plans[str(result["analysis_job_id"])].only == "Stack"


@pytest.mark.parametrize(
    "arguments",
    [
        ("p", "Nope", ["1000"]),
        ("p", "Stack", []),
        ("p", "Stack", ["bad"]),
        ("p", "Stack", ["1000"], 0),
    ],
)
def test_analyzer_run_validates_inputs(tmp_path: Path, arguments: tuple) -> None:
    tools, *_ = _tools(tmp_path)
    with pytest.raises(ToolInputError):
        tools["analyzer_run"](*arguments)


def test_analysis_status_reports_live_progress_only_while_running(tmp_path: Path) -> None:
    tools, manager, _, _ = _tools(tmp_path)
    job = manager.create("p")
    job_id = str(job["analysis_job_id"])
    assert tools["analysis_status"](job_id)["progress"] is None

    manager.journal.transition(job_id, "running")
    manager.publish_monitor(
        job_id,
        SimpleNamespace(
            getMessage=lambda: "Stack",
            getProgress=lambda: 40,
            getMaximum=lambda: 100,
            cancel=lambda: None,
        ),
    )
    progress = tools["analysis_status"](job_id)["progress"]
    assert (progress["message"], progress["progress"], progress["maximum"]) == ("Stack", 40, 100)
    assert progress["elapsed_seconds"] >= 0

    manager.journal.transition(job_id, "completed")
    assert tools["analysis_status"](job_id)["progress"] is None


class OpenWorkspace:
    input_root = Path("/in")

    def __init__(self, recorded: str | None, reused: bool) -> None:
        self.recorded, self.reused = recorded, reused
        self.closed: list[str] = []

    def open_program(self, binary, **_options):
        from ghidra_mcp.runtime import OpenedProgram

        return OpenedProgram("pid", self.reused)

    def list_open(self):
        return [{"program_id": "pid", "path": "x"}]

    def analysis_state(self, program_id: str):
        return {"analysis_profile": self.recorded, "objc_messages": None}

    def close(self, program_id: str) -> None:
        self.closed.append(program_id)


class OpenJobs:
    def __init__(self, active=None, fail: bool = False) -> None:
        self.active, self.fail, self.created = active, fail, []

    def active_job_for(self, program_id: str):
        return self.active

    def create_and_submit(self, program_id, submit, plan=None):
        if self.fail:
            raise RuntimeError("no scheduler")
        self.created.append(plan.label)
        return {"analysis_job_id": "job", "status": "queued"}


def _open(workspace, jobs, **arguments):
    from ghidra_mcp.tools.programs import register_program_tools

    registry = ToolRegistry(max_default_tools=None)
    register_program_tools(registry, workspace, jobs, lambda _job: None, SimpleNamespace())
    tools = {t.name: t.handler for t in registry.enabled_tools()}
    return tools["program_open"]("/in/app", **arguments)


def test_program_open_skips_analysis_already_done_for_the_same_bytes() -> None:
    jobs = OpenJobs()
    result = _open(OpenWorkspace("fast", reused=True), jobs)
    assert result["reused"] is True and result["status"] == "already_analyzed"
    assert result["analysis_job_id"] is None and jobs.created == []


def test_program_open_upgrades_a_fast_analysis_when_full_is_requested() -> None:
    jobs = OpenJobs()
    result = _open(OpenWorkspace("fast", reused=False), jobs, analysis_profile="full")
    assert jobs.created == ["full"] and result["analysis_profile"] == "full"


def test_program_open_returns_the_running_job_of_a_reused_session() -> None:
    active = {"analysis_job_id": "running-job", "status": "running", "profile": "fast"}
    jobs = OpenJobs(active)
    result = _open(OpenWorkspace(None, reused=True), jobs)
    assert (result["analysis_job_id"], result["status"], result["analysis_profile"]) == (
        "running-job",
        "running",
        "fast",
    )
    assert jobs.created == []


def test_program_open_rejects_stronger_profile_when_weaker_analysis_job_is_active() -> None:
    active = {"analysis_job_id": "running-job", "status": "running", "profile": "fast"}
    jobs = OpenJobs(active)
    with pytest.raises(ToolInputError, match=r"running-job.*profile=fast.*analysis_profile=full"):
        _open(OpenWorkspace(None, reused=True), jobs, analysis_profile="full")
    assert jobs.created == []


def test_program_open_accepts_weaker_profile_when_full_analysis_job_is_active() -> None:
    active = {"analysis_job_id": "full-job", "status": "queued", "profile": "full"}
    jobs = OpenJobs(active)
    result = _open(OpenWorkspace(None, reused=True), jobs, analysis_profile="fast")
    assert (result["analysis_job_id"], result["status"], result["analysis_profile"]) == (
        "full-job",
        "queued",
        "full",
    )
    assert jobs.created == []


def test_scheduling_failure_closes_a_new_session_but_never_a_reused_one() -> None:
    fresh, shared = OpenWorkspace(None, reused=False), OpenWorkspace(None, reused=True)
    for workspace in (fresh, shared):
        with pytest.raises(RuntimeError, match="no scheduler"):
            _open(workspace, OpenJobs(fail=True))
    assert fresh.closed == ["pid"] and shared.closed == []
