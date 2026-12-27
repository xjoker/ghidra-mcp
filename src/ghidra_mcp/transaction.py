"""Ghidra 写操作的原子事务边界。"""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
import logging
from typing import Any

_LOGGER = logging.getLogger(__name__)


def _undo_matches_description(undo_name: str, description: str) -> bool:
    return undo_name == description or undo_name.endswith(f": {description}")


@contextmanager
def program_transaction(
    program: Any,
    description: str,
    *,
    persist: Callable[[], None] | None = None,
    finalize: Callable[[], AbstractContextManager[Any]] | None = None,
    on_rollback: Callable[[], None] | None = None,
) -> Iterator[None]:
    transaction_id = program.startTransaction(description)
    try:
        yield
    except BaseException:
        program.endTransaction(transaction_id, False)
        raise
    committed = False
    try:
        with finalize() if finalize is not None else nullcontext():
            program.endTransaction(transaction_id, True)
            committed = True
            if persist is not None:
                persist()
    except BaseException:
        if not committed:
            program.endTransaction(transaction_id, False)
        elif persist is not None:
            _LOGGER.warning("事务持久化失败（%s）", description, exc_info=True)
            undo_name = str(program.getUndoName()) if program.canUndo() else ""
            if not program.canUndo() or not _undo_matches_description(undo_name, description):
                raise RuntimeError(f"持久化失败，且无法安全撤销事务：{description}") from None
            program.undo()
            if on_rollback is not None:
                try:
                    on_rollback()
                except Exception:
                    _LOGGER.warning("回滚后日志更新失败（%s）", description, exc_info=True)
        raise
