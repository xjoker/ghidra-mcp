from pathlib import Path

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
