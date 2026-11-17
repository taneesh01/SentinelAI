"""
FastAPI Single Entrypoint for SentinelAI.

Locked Contract v1.5 §2.2, §6.1, §8.1:
- Single FastAPI entrypoint & lifespan management.
- Process-level exclusivity lock via fcntl.flock on .server.lock.
- Startup initialization: WAL mode, table creation, reconciliation, bootstrap admin.
- Graceful shutdown awaiting active execution tasks up to 15s.
- 1 MB request body limit middleware.
- Security headers middleware.
- Modular router mounting: /auth, /users, /investigations, /approve, /audit, and preserved /health.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import os
from typing import Any, AsyncGenerator

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.api.approvals import router as approvals_router
from backend.app.api.audit import router as audit_router
from backend.app.api.auth import router as auth_router
from backend.app.api.ingest import (
    investigations_evidence_router,
    router as ingest_router,
)
from backend.app.api.investigations import router as investigations_router
from backend.app.api.metrics import router as metrics_router
from backend.app.api.stats import router as stats_router
from backend.app.api.users import router as users_router
from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.store import (
    bootstrap_admin,
    init_auth_db,
    reconcile_startup_claims,
)
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    _active_execution_tasks,
    acquire_process_exclusivity,
    has_active_workers,
    release_process_exclusivity,
    set_shutting_down,
    wait_for_all_workers_drain,
)
from backend.app.graph.service import close_shared_checkpointer
from backend.app.registry.store import init_registry_db

MAX_BODY_BYTES = 1024 * 1024  # 1 MB (§8.1, T11-BOUND1)


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforces 1 MB maximum request body size limit."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    return Response(
                        content='{"detail": "Request body exceeds 1 MB limit."}',
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        media_type="application/json",
                    )
            except ValueError:
                pass

        # Also guard streaming body
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return Response(
                content='{"detail": "Request body exceeds 1 MB limit."}',
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                media_type="application/json",
            )

        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies strict security response headers."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # Preserve default-src 'none' on API and test routes; allow restrictive SPA CSP on UI routes
        if request.url.path.startswith(("/ui", "/assets")) or request.url.path in ("/", "/index.html"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self' http://localhost:* http://127.0.0.1:*; "
                "font-src 'self' data:; "
                "frame-ancestors 'none';"
            )
        else:
            response.headers["Content-Security-Policy"] = "default-src 'none'"
        return response


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Lifespan context manager orchestrating startup reconciliation and graceful shutdown."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH

    # 0. Reset shutdown state on startup (§6.1)
    set_shutting_down(False)
    from backend.app.execution.admission import get_admission_controller, reset_admission_controller
    reset_admission_controller()

    # 1. Establish process exclusivity (§6.1, T11-API9)
    try:
        acquire_process_exclusivity(settings.server_lock_path)
    except RuntimeError:
        # Re-raise to prevent startup if another process is running
        raise

    try:
        # 2. Initialize Phase 10 consumption and audit tables
        ensure_consumption_table(db_path)

        # 3. Initialize Phase 11 auth tables and verify WAL mode (§2.3)
        init_auth_db(db_path)

        # 3b. Initialize Phase 12 investigation registry table and indexes
        conn = create_audit_connection(db_path)
        try:
            init_registry_db(conn)
            from backend.app.ingestion.evidence_store import ensure_evidence_table
            ensure_evidence_table(conn)
            from backend.app.ingestion.buffer import ensure_ingestion_buffer_table
            ensure_ingestion_buffer_table(conn)
        finally:
            conn.close()

        # 3c. Initialize shared graph with configured checkpointer
        from backend.app.graph.service import get_shared_checkpointer, reset_shared_graph
        reset_shared_graph()

        # 4. Deterministic startup reconciliation sweep (§6.3)
        reconcile_startup_claims(db_path)

        # 4b. Reconcile in-flight ingestion buffer records
        conn = create_audit_connection(db_path)
        try:
            from backend.app.ingestion.buffer import reconcile_ingestion_buffer
            reconcile_ingestion_buffer(conn, checkpointer=get_shared_checkpointer())
        finally:
            conn.close()

        # 5. Bootstrap administrator account (§4.4)
        bootstrap_admin(
            db_path=db_path,
            secret_path=settings.bootstrap_secret_path,
            app_env=settings.app_env,
            initial_password=settings.initial_admin_password,
        )

        # 5b. Ollama model warm-up (Phase 13.1 §1)
        if getattr(settings, "ollama_warmup_on_startup", True) and settings.llm_provider == "ollama":
            from backend.app.llm.client import warmup_ollama
            import logging
            lifespan_logger = logging.getLogger("sentinelai.lifespan")
            warmed = await asyncio.to_thread(
                warmup_ollama,
                model=settings.ollama_model,
                timeout=getattr(settings, "ollama_warmup_timeout_seconds", 120.0),
                keep_alive=getattr(settings, "ollama_keep_alive", "30m"),
            )
            if warmed:
                lifespan_logger.info("Startup model pre-warming completed for model '%s'", settings.ollama_model)
            else:
                lifespan_logger.warning(
                    "Startup model pre-warming could not be completed for model '%s'. "
                    "Application will start in DEGRADED mode.",
                    settings.ollama_model,
                )

        # 5c. Initialize observability metrics on startup
        from backend.app.observability.metrics import (
            APP_READINESS,
            APP_STARTUP_TOTAL,
            DB_CONNECTED,
        )
        APP_STARTUP_TOTAL.inc()
        APP_READINESS.set(1.0)
        DB_CONNECTED.set(1.0)

        yield

    finally:
        # 6. Stop accepting new execution work
        set_shutting_down(True)
        get_admission_controller().shutdown()
        from backend.app.observability.metrics import (
            APP_READINESS,
            APP_SHUTDOWN_TOTAL,
        )
        APP_SHUTDOWN_TOTAL.inc()
        APP_READINESS.set(0.0)

        # 7. Graceful shutdown: wait up to shutdown_timeout_seconds for active tasks (§6.1)
        if _active_execution_tasks:
            tasks = list(_active_execution_tasks)
            _, pending = await asyncio.wait(tasks, timeout=settings.shutdown_timeout_seconds)
            for t in pending:
                t.cancel()

        # 8. Drain synchronous worker threads up to shutdown_timeout_seconds
        workers_drained = await wait_for_all_workers_drain(timeout=settings.shutdown_timeout_seconds)

        # 9. Fail-closed verification: Never close checkpointer or release lock if workers remain active
        if not workers_drained or has_active_workers():
            import logging
            logging.getLogger("sentinelai.lifecycle").error(
                "SHUTDOWN_DRAIN_TIMEOUT: Active worker threads could not be drained within timeout. "
                "Failing closed: preserving SQLite connection and retaining process exclusivity lock."
            )
        else:
            # All workers cleanly disengaged; safe to close checkpointer and release process lock
            close_shared_checkpointer()
            release_process_exclusivity()


def create_app() -> FastAPI:
    """FastAPI application factory configuring routes, middleware, and documentation."""
    settings = get_settings()
    is_prod = settings.app_env.lower() == "production"

    app_instance = FastAPI(
        title="SentinelAI",
        version="0.2.0",
        lifespan=lifespan,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )

    # Middleware registration
    from backend.app.observability.middleware import CorrelationMiddleware
    app_instance.add_middleware(CorrelationMiddleware)
    app_instance.add_middleware(SecurityHeadersMiddleware)
    app_instance.add_middleware(BodySizeLimitMiddleware)
    app_instance.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Mount sub-routers
    app_instance.include_router(auth_router)
    app_instance.include_router(users_router)
    app_instance.include_router(investigations_router)
    app_instance.include_router(ingest_router)
    app_instance.include_router(investigations_evidence_router)
    app_instance.include_router(approvals_router)
    app_instance.include_router(audit_router)
    app_instance.include_router(stats_router)
    app_instance.include_router(metrics_router)

    # Mount production frontend if dist directory exists
    frontend_dist = os.path.abspath(
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "frontend", "dist")
    )
    if os.path.isdir(frontend_dist):
        app_instance.mount("/ui", StaticFiles(directory=frontend_dist, html=True), name="ui")

    @app_instance.get("/health")
    def health() -> dict:
        """Preserved health route accessible without authentication (P11-I10, T11-RBAC1)."""
        cfg = get_settings()
        from backend.app.llm.metrics import get_inference_metrics
        from backend.app.llm.circuit_breaker import get_circuit_breaker
        from backend.app.execution.admission import get_admission_controller

        metrics = get_inference_metrics()
        cb = get_circuit_breaker()
        adm = get_admission_controller()
        adm_stats = adm.snapshot_metrics()

        db_path = cfg.audit_db_path or DEFAULT_AUDIT_DB_PATH
        db_ok = True
        try:
            conn = create_audit_connection(db_path)
            conn.execute("SELECT 1;").fetchone()
            conn.close()
        except Exception:
            db_ok = False

        subsystems = {
            "database": {"status": "ok" if db_ok else "unreachable"},
            "admission": {
                "status": "ok" if not adm_stats["is_shutting_down"] else "shutting_down",
                "active": adm_stats["active"],
                "queued": adm_stats["queued"],
                "capacity_utilization": adm_stats["capacity_utilization"],
            },
            "circuit_breaker": {
                "state": cb.state.value,
                "status": "ok" if cb.state.value == "CLOSED" else "degraded",
            },
            "llm": {
                "status": "ok" if cb.state.value == "CLOSED" and metrics.readiness.is_connected else "degraded",
            },
        }

        return {
            "status": "ok",
            "app_env": cfg.app_env,
            "llm_provider": cfg.llm_provider,
            "checkpointer_backend": cfg.checkpointer_backend,
            "phase": "11",
            "llm_readiness": metrics.readiness.to_dict(),
            "subsystems": subsystems,
        }

    @app_instance.get("/ready")
    def ready(response: Response) -> dict:
        """Readiness probe communicating whether application can safely accept new submissions."""
        cfg = get_settings()
        from backend.app.execution.admission import get_admission_controller
        from backend.app.llm.circuit_breaker import get_circuit_breaker

        adm = get_admission_controller()
        adm_stats = adm.snapshot_metrics()
        cb = get_circuit_breaker()

        db_path = cfg.audit_db_path or DEFAULT_AUDIT_DB_PATH
        db_ok = True
        try:
            conn = create_audit_connection(db_path)
            conn.execute("SELECT 1;").fetchone()
            conn.close()
        except Exception:
            db_ok = False

        if not db_ok:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"ready": False, "reason": "DATABASE_UNAVAILABLE"}

        if adm_stats["is_shutting_down"]:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"ready": False, "reason": "SHUTTING_DOWN"}

        if adm_stats["admitted"] >= adm_stats["max_admitted"]:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"ready": False, "reason": "QUEUE_SATURATED"}

        # Note: If Ollama circuit breaker is OPEN, application remains ready to buffer submissions
        # and execute degraded investigations without marking process unready.
        llm_status = "degraded" if cb.state.value != "CLOSED" else "operational"
        return {
            "ready": True,
            "llm_status": llm_status,
            "circuit_breaker": cb.state.value,
            "active_investigations": adm_stats["active"],
            "queued_investigations": adm_stats["queued"],
        }

    return app_instance


app = create_app()
