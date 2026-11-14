"""
Phase 11 Task-Shielded Execution Ownership & Single-Process Exclusivity.

Locked Contract v1.5 §6.1:
- Intra-process per-investigation mutex registry (asyncio.Lock).
- Task-shielded execution ownership decoupled from HTTP request coroutines.
- Process exclusivity via OS-level advisory file locking (fcntl.flock).
- Strong module-level task references preventing premature garbage collection.
- Safe garbage collection of inactive, unlocked mutex entries.
"""
from __future__ import annotations

import asyncio
import fcntl
import os
import sys
import threading
from typing import Any, Callable, Coroutine, Set

# In-memory per-investigation mutex registry
_investigation_locks: dict[str, asyncio.Lock] = {}
_registry_lock = threading.Lock()

# Strong references to active execution tasks
_active_execution_tasks: Set[asyncio.Task[Any]] = set()
_active_investigation_tasks: dict[str, asyncio.Task[Any]] = {}


def get_investigation_lock(investigation_id: str) -> asyncio.Lock:
    """Retrieve or allocate the per-investigation asyncio.Lock."""
    with _registry_lock:
        if investigation_id not in _investigation_locks:
            _investigation_locks[investigation_id] = asyncio.Lock()
        return _investigation_locks[investigation_id]


def sweep_inactive_locks() -> int:
    """Safely sweep unlocked, unreferenced mutex entries from memory."""
    with _registry_lock:
        to_delete = []
        for inv_id, lock in _investigation_locks.items():
            if not lock.locked() and inv_id not in _active_investigation_tasks:
                to_delete.append(inv_id)
        for inv_id in to_delete:
            del _investigation_locks[inv_id]
        return len(to_delete)


def clear_execution_ownership_state() -> None:
    """Reset execution ownership state (testing support)."""
    with _registry_lock:
        _investigation_locks.clear()
        _active_execution_tasks.clear()
        _active_investigation_tasks.clear()


# Process exclusivity via file lock
_server_lock_file: Any = None


def acquire_process_exclusivity(lock_path: str = "./.server.lock") -> Any:
    """Acquire an exclusive, non-blocking file lock preventing overlapping API processes."""
    global _server_lock_file
    abs_path = os.path.abspath(lock_path)
    f = open(abs_path, "w")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        _server_lock_file = f
        return f
    except (BlockingIOError, OSError) as e:
        f.close()
        raise RuntimeError(
            f"Process exclusivity violation: another SentinelAI process is currently running on {abs_path}."
        ) from e


def release_process_exclusivity() -> None:
    """Release process exclusivity file lock."""
    global _server_lock_file
    if _server_lock_file is not None:
        try:
            fcntl.flock(_server_lock_file.fileno(), fcntl.LOCK_UN)
            _server_lock_file.close()
        except Exception:
            pass
        _server_lock_file = None
