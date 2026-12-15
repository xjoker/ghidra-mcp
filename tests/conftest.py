from collections.abc import Iterator
from pathlib import Path
import tempfile

import pytest

from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets


@pytest.fixture
def transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(tmp_path / "transfer-files"),
        tickets=TransferTickets(ttl_seconds=900),
        public_url="https://mcp.example",
        max_upload_bytes=1024 * 1024,
    )


@pytest.fixture()
def uds_dir(tmp_path: Path) -> Iterator[Path]:
    """返回长度受控的 UDS 目录（规避 macOS AF_UNIX 104 字节路径上限）。"""

    candidate = tmp_path / "ipc"
    if len(str(candidate)) <= 80:
        candidate.mkdir(parents=True, exist_ok=True)
        yield candidate
        return
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="u_") as short_dir:
        yield Path(short_dir)
