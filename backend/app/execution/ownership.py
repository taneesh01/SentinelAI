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
import time
from typing import Any, Callable, Coroutine, Set

# In-memory per-investigation mutex registry
_investigation_locks: dict[str, asyncio.Lock] = {}
_registry_lock = threading.RLock()

# Strong references to active execution tasks
_active_execution_tasks: Set[asyncio.Task[Any]] = set()
_active_investigation_tasks: dict[str, asyncio.Task[Any]] = {}

# Active synchronous worker execution tracking
_active_worker_events: dict[str, threading.Event] = {}

# Application shutdown status
_server_shutting_down = False


def is_shutting_down() -> bool:
    """Return True if application shutdown is in progress."""
    return _server_shutting_down


def set_shutting_down(val: bool = True) -> None:
    """Set application shutdown state."""
    global _server_shutting_down
    _server_shutting_down = val


def register_worker_start(investigation_id: str) -> threading.Event:
    """Register that a synchronous worker thread has started execution for an investigation."""
    with _registry_lock:
        ev = threading.Event()
        _active_worker_events[investigation_id] = ev
        return ev


def register_worker_done(investigation_id: str) -> None:
    """Register that a synchronous worker thread has terminated execution."""
    with _registry_lock:
        ev = _active_worker_events.get(investigation_id)
        if ev is not None:
            ev.set()
        _active_worker_events.pop(investigation_id, None)


def is_worker_active(investigation_id: str) -> bool:
    """Check if a synchronous worker thread is currently active for an investigation."""
    with _registry_lock:
        ev = _active_worker_events.get(investigation_id)
        if ev is None:
            return False
        return not ev.is_set()


def has_active_workers() -> bool:
    """Check if any synchronous worker thread is currently running."""
    with _registry_lock:
        return any(not ev.is_set() for ev in _active_worker_events.values())


def active_worker_count() -> int:
    """Return count of active synchronous worker threads."""
    with _registry_lock:
        return sum(1 for ev in _active_worker_events.values() if not ev.is_set())


async def wait_for_worker_disengage(investigation_id: str, timeout: float | None = None) -> bool:
    """Wait for a specific investigation worker thread to complete and disengage.

    Tolerates asyncio cancellation of caller so that mutex release is delayed until
    the worker thread genuinely completes.
    """
    deadline = time.time() + timeout if timeout is not None else None
    while is_worker_active(investigation_id):
        if deadline is not None and time.time() >= deadline:
            return False
        try:
            await asyncio.sleep(0.02)
        except asyncio.CancelledError:
            if deadline is not None and time.time() >= deadline:
                return False
            # Continue waiting despite cancellation to prevent premature lock release
            pass
    return True


async def wait_for_all_workers_drain(timeout: float = 15.0) -> bool:
    """Wait for all active synchronous worker threads to drain during shutdown."""
    deadline = time.time() + timeout
    while has_active_workers():
        if time.time() >= deadline:
            return False
        try:
            await asyncio.sleep(0.05)
        except asyncio.CancelledError:
            if time.time() >= deadline:
                return False
            pass
    return True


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
            if not lock.locked() and inv_id not in _active_investigation_tasks and not is_worker_active(inv_id):
                to_delete.append(inv_id)
        for inv_id in to_delete:
            del _investigation_locks[inv_id]
        return len(to_delete)


def clear_execution_ownership_state() -> None:
    """Reset execution ownership state (testing support)."""
    global _server_shutting_down
    with _registry_lock:
        _investigation_locks.clear()
        _active_execution_tasks.clear()
        _active_investigation_tasks.clear()
        _active_worker_events.clear()
        _server_shutting_down = False
    try:
        from backend.app.execution.admission import reset_admission_controller
        reset_admission_controller()
    except ImportError:
        pass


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
