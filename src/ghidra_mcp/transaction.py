"""Ghidra 写操作的原子事务边界。"""

from contextlib import AbstractContextManager, contextmanager, nullcontext
from collections.abc import Callable, Iterator
from typing import Any


@contextmanager
def program_transaction(
    program: Any,
    description: str,
    *,
    persist: Callable[[], None] | None = None,
    finalize: Callable[[], AbstractContextManager[Any]] | None = None,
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
        elif persist is not None and (
            not program.canUndo() or str(program.getUndoName()) != description
        ):
            raise RuntimeError(f"持久化失败，且无法安全撤销事务：{description}") from None
        elif persist is not None:
            program.undo()
        raise
