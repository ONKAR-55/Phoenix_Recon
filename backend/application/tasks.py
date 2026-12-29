"""Persistent background task manager with cooperative cancellation."""

from __future__ import annotations

import json
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable

from backend.core.errors import NotFoundError, PhoenixError, ValidationError
from backend.core.security import redact_secrets
from backend.domain.enums import TaskStatus
from backend.domain.models import BackgroundTask
from backend.infrastructure.db import DatabaseManager, utc_now_iso

_TERMINAL_TASK_STATUSES = frozenset(
    {
        TaskStatus.CANCELLED.value,
        TaskStatus.COMPLETED.value,
        TaskStatus.PARTIAL.value,
        TaskStatus.FAILED.value,
    }
)


class TaskCancelledError(PhoenixError):
    """Raised cooperatively when a background task is cancelled."""

    code = "task_cancelled"
    http_status = 409


class CancellationToken:
    """Thread-safe cooperative cancellation signal for long-running tasks."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._callbacks: list[Callable[[], None]] = []

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def is_set(self) -> bool:
        return self._event.is_set()

    def cancel(self) -> None:
        with self._lock:
            already = self._event.is_set()
            self._event.set()
            callbacks = list(self._callbacks) if not already else []
        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass

    def register_callback(self, callback: Callable[[], None]) -> None:
        invoke_now = False
        with self._lock:
            if self._event.is_set():
                invoke_now = True
            else:
                self._callbacks.append(callback)
        if invoke_now:
            try:
                callback()
            except Exception:
                pass

    def raise_if_cancelled(self, message: str = "Task was cancelled.") -> None:
        if self._event.is_set():
            raise TaskCancelledError(message)


@dataclass(slots=True)
class TaskContext:
    """Execution context passed to background task callables."""

    task_id: str
    token: CancellationToken
    _manager: "TaskManager"

    def update_progress(self, progress_percent: int, message: str | None = None) -> None:
        self._manager.update_progress(self.task_id, progress_percent, message=message)


def _row_to_task(row: Any) -> BackgroundTask:
    return BackgroundTask(
        id=row["id"],
        project_id=row["project_id"],
        project_version_id=row["project_version_id"],
        task_type=row["task_type"],
        status=row["status"],
        progress_percent=int(row["progress_percent"]),
        message=row["message"],
        result_json=row["result_json"],
        error_code=row["error_code"],
        error_message=row["error_message"],
        created_at=row["created_at"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
    )


class TaskManager:
    """Executes background tasks with SQLite persistence and cooperative cancellation."""

    def __init__(self, db: DatabaseManager, *, max_workers: int = 4) -> None:
        self.db = db
        self._executor = ThreadPoolExecutor(max_workers=max(1, max_workers), thread_name_prefix="phx-task")
        self._lock = threading.RLock()
        self._tokens: dict[str, CancellationToken] = {}
        self._futures: dict[str, Future[Any]] = {}
        self._is_shutdown = False

    def submit_task(
        self,
        task_type: str,
        fn: Callable[[TaskContext], Any],
        *,
        project_id: str | None = None,
        project_version_id: str | None = None,
        message: str | None = None,
        task_id: str | None = None,
    ) -> BackgroundTask:
        if not task_type or not task_type.strip():
            raise ValidationError("task_type must not be empty.")

        with self._lock:
            if self._is_shutdown:
                raise ValidationError("TaskManager is shutting down and cannot accept new tasks.")

            tid = task_id or str(uuid.uuid4())
            now = utc_now_iso()
            token = CancellationToken()
            safe_msg = str(redact_secrets(message)) if message is not None else None

            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO background_tasks (
                        id, project_id, project_version_id, task_type,
                        status, progress_percent, message, created_at
                    ) VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        tid,
                        project_id,
                        project_version_id,
                        task_type.strip(),
                        TaskStatus.QUEUED.value,
                        safe_msg,
                        now,
                    ),
                )

            self._tokens[tid] = token
            ctx = TaskContext(task_id=tid, token=token, _manager=self)
            future = self._executor.submit(self._run_task, tid, fn, ctx)
            self._futures[tid] = future
            return self.get_task(tid)

    def _run_task(self, task_id: str, fn: Callable[[TaskContext], Any], ctx: TaskContext) -> None:
        started = utc_now_iso()
        if ctx.token.is_cancelled:
            self._finalize_cancelled(task_id, started_at=started)
            return

        with self.db.write_transaction() as conn:
            row = conn.execute(
                "SELECT status FROM background_tasks WHERE id = ?", (task_id,)
            ).fetchone()
            if row is None:
                return
            if row["status"] in _TERMINAL_TASK_STATUSES:
                return
            if row["status"] == TaskStatus.CANCELLING.value or ctx.token.is_cancelled:
                conn.execute(
                    """
                    UPDATE background_tasks
                    SET status = ?, started_at = COALESCE(started_at, ?), finished_at = ?
                    WHERE id = ?
                    """,
                    (TaskStatus.CANCELLED.value, started, utc_now_iso(), task_id),
                )
                return
            conn.execute(
                """
                UPDATE background_tasks
                SET status = ?, started_at = ?
                WHERE id = ?
                """,
                (TaskStatus.RUNNING.value, started, task_id),
            )

        try:
            result = fn(ctx)
            finished = utc_now_iso()

            final_status = TaskStatus.COMPLETED.value
            final_message: str | None = None
            result_payload: Any = result

            if isinstance(result, dict):
                requested_status = result.get("status")
                if requested_status in {
                    TaskStatus.COMPLETED.value,
                    TaskStatus.PARTIAL.value,
                    TaskStatus.CANCELLED.value,
                    TaskStatus.FAILED.value,
                }:
                    final_status = str(requested_status)
                if result.get("message") is not None:
                    final_message = str(redact_secrets(str(result["message"])))

            if ctx.token.is_cancelled and final_status not in {
                TaskStatus.PARTIAL.value,
                TaskStatus.FAILED.value,
            }:
                final_status = TaskStatus.CANCELLED.value

            serialized_result = (
                json.dumps(redact_secrets(result_payload), default=str)
                if result_payload is not None
                else None
            )

            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE background_tasks
                    SET status = ?,
                        progress_percent = CASE WHEN ? = 'completed' THEN 100 ELSE progress_percent END,
                        message = COALESCE(?, message),
                        result_json = ?,
                        finished_at = ?
                    WHERE id = ?
                    """,
                    (
                        final_status,
                        final_status,
                        final_message,
                        serialized_result,
                        finished,
                        task_id,
                    ),
                )
        except TaskCancelledError as exc:
            self._finalize_cancelled(task_id, message=exc.message, started_at=started)
        except Exception as exc:
            finished = utc_now_iso()
            error_code = getattr(exc, "code", type(exc).__name__)
            error_msg = str(redact_secrets(str(exc)))
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE background_tasks
                    SET status = ?,
                        error_code = ?,
                        error_message = ?,
                        finished_at = ?
                    WHERE id = ?
                    """,
                    (
                        TaskStatus.FAILED.value,
                        str(error_code),
                        error_msg,
                        finished,
                        task_id,
                    ),
                )
        finally:
            with self._lock:
                self._tokens.pop(task_id, None)
                self._futures.pop(task_id, None)

    def _finalize_cancelled(
        self,
        task_id: str,
        *,
        message: str | None = None,
        started_at: str | None = None,
    ) -> None:
        now = utc_now_iso()
        safe_msg = str(redact_secrets(message)) if message else "Task cancelled."
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE background_tasks
                SET status = ?,
                    message = COALESCE(?, message),
                    started_at = COALESCE(started_at, ?),
                    finished_at = COALESCE(finished_at, ?)
                WHERE id = ?
                """,
                (TaskStatus.CANCELLED.value, safe_msg, started_at, now, task_id),
            )
        with self._lock:
            self._tokens.pop(task_id, None)
            self._futures.pop(task_id, None)

    def update_progress(
        self,
        task_id: str,
        progress_percent: int,
        *,
        message: str | None = None,
    ) -> None:
        bounded = max(0, min(100, int(progress_percent)))
        safe_msg = str(redact_secrets(message)) if message is not None else None
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE background_tasks
                SET progress_percent = ?,
                    message = COALESCE(?, message)
                WHERE id = ?
                """,
                (bounded, safe_msg, task_id),
            )

    def attach_version(self, task_id: str, project_version_id: str) -> None:
        with self.db.write_transaction() as conn:
            conn.execute(
                "UPDATE background_tasks SET project_version_id = ? WHERE id = ?",
                (project_version_id, task_id),
            )

    def get_task(self, task_id: str) -> BackgroundTask:
        row = self.db.fetch_one(
            "SELECT * FROM background_tasks WHERE id = ?",
            (task_id,),
        )
        if row is None:
            raise NotFoundError(f"Background task {task_id!r} was not found.")
        return _row_to_task(row)

    def list_tasks(
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BackgroundTask]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        bounded_limit = max(1, min(500, int(limit)))
        params.append(bounded_limit)
        rows = self.db.fetch_all(
            f"SELECT * FROM background_tasks {where_sql} ORDER BY created_at DESC LIMIT ?",
            tuple(params),
        )
        return [_row_to_task(row) for row in rows]

    def cancel_task(self, task_id: str) -> BackgroundTask:
        task = self.get_task(task_id)
        if task.status in _TERMINAL_TASK_STATUSES:
            return task

        with self._lock:
            token = self._tokens.get(task_id)
            future = self._futures.get(task_id)

        if token is not None:
            token.cancel()

        if future is not None and future.cancel():
            self._finalize_cancelled(task_id, message="Cancelled before execution.")
            return self.get_task(task_id)

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE background_tasks
                SET status = ?
                WHERE id = ? AND status IN ('queued', 'running', 'cancelling')
                """,
                (TaskStatus.CANCELLING.value, task_id),
            )
        return self.get_task(task_id)

    def cancel_project_tasks(
        self,
        project_id: str,
        *,
        wait_seconds: float = 5.0,
    ) -> list[BackgroundTask]:
        active = self.db.fetch_all(
            """
            SELECT id FROM background_tasks
            WHERE project_id = ?
              AND status IN ('queued', 'running', 'cancelling')
            """,
            (project_id,),
        )
        cancelled: list[BackgroundTask] = []
        futures_to_wait: list[Future[Any]] = []
        for row in active:
            tid = row["id"]
            with self._lock:
                fut = self._futures.get(tid)
                if fut is not None:
                    futures_to_wait.append(fut)
            cancelled.append(self.cancel_task(tid))

        if wait_seconds > 0 and futures_to_wait:
            from concurrent.futures import wait

            wait(futures_to_wait, timeout=wait_seconds)

        return [self.get_task(t.id) for t in cancelled]

    def wait_for_task(self, task_id: str, *, timeout: float | None = 30.0) -> BackgroundTask:
        with self._lock:
            future = self._futures.get(task_id)
        if future is not None:
            future.result(timeout=timeout)
        return self.get_task(task_id)

    def shutdown(self, *, wait: bool = True, timeout: float = 10.0) -> None:
        with self._lock:
            self._is_shutdown = True
            tokens = list(self._tokens.values())
            futures = list(self._futures.values())

        for token in tokens:
            token.cancel()

        if wait and futures:
            from concurrent.futures import wait as wait_futures

            wait_futures(futures, timeout=timeout)

        self._executor.shutdown(wait=wait, cancel_futures=True)
