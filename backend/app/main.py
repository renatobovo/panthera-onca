import logging
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.api.v1.router import api_v1_router
from app.core.cache import response_cache
from app.core.config import settings
from app.core.database import SessionLocal, ensure_performance_indexes
from app.core.redis_store import distributed_store
from app.core.security import decode_token
from app.core.tenant_context import set_current_tenant
from app.initial_data import init_db
from app.services.sod_service import append_chained_audit_log

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("panthera_onca")

# Lightweight per-IP sliding window rate limiter (enabled via RATE_LIMIT_ENABLED=True)
_rate_buckets = defaultdict(deque)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing Panthera onca Security Engine & Database...")
    distributed_store.configure(settings.REDIS_URL)
    from app.core.database import Base, engine
    Base.metadata.create_all(bind=engine)
    ensure_performance_indexes()
    db = SessionLocal()
    try:
        init_db(db)
        from app.services.ai_provider_service import seed_ai_providers
        from app.services.regulatory_engine_service import seed_regulatory_baselines
        from app.services.regulatory_monitor_service import seed_watchlist_sources
        seed_regulatory_baselines(db)
        seed_watchlist_sources(db)
        seed_ai_providers(db)
        ensure_performance_indexes()
        logger.info("Panthera onca database models, schema migrations, regulatory baselines & seed telemetry loaded successfully.")
    except Exception as e:
        logger.error(f"Error during initial data loading: {e}")
    finally:
        db.close()
    yield
    logger.info("Shutting down Panthera onca Security Engine.")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "Unified Cyber Security Cockpit & CSMA Control Plane (2027 Edition) - "
        "GRC, Risk Register, Blue Team (SOAR/SIEM/TI), Red Team (CTEM/STRIDE/Tools), "
        "Secure Architecture (Zero Trust / AI Guardrails / PQC), Connectors & Audit Trail."
    ),
    lifespan=lifespan
)

# CORS Middleware configuration (explicit methods & headers)
app.add_middleware(GZipMiddleware, minimum_size=512)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID", "X-Process-Time-Ms"],
)


@app.middleware("http")
async def security_and_observability_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    start = time.perf_counter()

    # Payload size guard (prevents memory exhaustion DoS on ingestion endpoints)
    content_len_hdr = request.headers.get("content-length")
    if content_len_hdr:
        try:
            if int(content_len_hdr) > settings.MAX_REQUEST_BODY_BYTES:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": f"Request payload exceeds limit ({settings.MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MB)."},
                    headers={"X-Request-ID": request_id},
                )
        except ValueError:
            pass

    # Distributed (Redis) or single-worker in-memory API rate limiting
    if settings.RATE_LIMIT_ENABLED and request.url.path.startswith("/api/"):
        client_ip = request.client.host if request.client else "unknown"
        allowed, _ = distributed_store.check_rate_limit(client_ip, settings.RATE_LIMIT_PER_MINUTE)
        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please try again shortly."},
                headers={"Retry-After": "60", "X-Request-ID": request_id},
            )

    # Bind per-request tenant context (for application isolation & PostgreSQL RLS helper)
    set_current_tenant(request.headers.get("X-Tenant-Code") or request.query_params.get("org_code"))

    response = await call_next(request)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    # Automatic cache invalidation + tamper-evident traceability for all mutating API operations
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.url.path.startswith("/api/"):
        response_cache.invalidate_all()
        if not request.url.path.endswith(("/auth/login", "/auth/passkey-login")):
            actor_name = "anonymous_demo" if settings.demo_mode_enabled else "unauthenticated"
            actor_role = "admin" if settings.demo_mode_enabled else "unknown"
            auth_hdr = request.headers.get("Authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                decoded = decode_token(auth_hdr.split(" ", 1)[1].strip())
                if decoded:
                    actor_name = decoded.get("username") or decoded.get("sub") or actor_name
                    actor_role = decoded.get("role") or actor_role
            try:
                audit_db = SessionLocal()
                try:
                    append_chained_audit_log(
                        db=audit_db,
                        actor_username=str(actor_name)[:100],
                        actor_role=str(actor_role)[:50],
                        action=f"HTTP_{request.method}",
                        resource_type="API_OPERATION",
                        resource_id=request.url.path[:100],
                        details=f"{request.method} {request.url.path} -> HTTP {response.status_code} ({elapsed_ms}ms)",
                        ip_address=(request.client.host if request.client else "127.0.0.1"),
                        http_method=request.method,
                        endpoint_path=request.url.path[:255],
                        status_code=response.status_code,
                        user_agent=request.headers.get("User-Agent"),
                    )
                    audit_db.commit()
                finally:
                    audit_db.close()
            except Exception as audit_err:
                logger.debug(f"Traceability middleware skip: {audit_err}")

    # Hardened HTTP security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "media-src 'self' blob: mediastream:; "
        "connect-src 'self'; "
        "worker-src 'self' blob:; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"
    elif request.url.path.startswith(("/assets/", "/vendor/")) and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=86400"
    elif request.url.path.endswith((".js", ".css")) and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=3600"
    elif response.status_code >= 400:
        response.headers["Cache-Control"] = "no-store"
    elif request.url.path == "/" or request.url.path.endswith(".html"):
        response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled exception on {request.method} {request.url.path}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "Internal server error occurred." if not settings.DEBUG else str(exc),
            "path": request.url.path,
        },
    )


app.include_router(api_v1_router, prefix="/api")


@app.get("/health", tags=["Health & Status"])
def health_check():
    db_status = "healthy"
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
        finally:
            db.close()
    except Exception as exc:
        logger.error(f"Database healthcheck failed: {exc}")
        db_status = "degraded"

    return {
        "status": "healthy" if db_status == "healthy" else "degraded",
        "database": db_status,
        "system": "Panthera onca - Cyber Security Cockpit",
        "version": settings.VERSION,
        "edition": "2027",
        "mode": settings.ENVIRONMENT,
        "demo_mode": settings.demo_mode_enabled,
        "state_backend": distributed_store.backend_mode,
        "air_gapped_frontend": True,
        "production_readiness_issues_count": len(settings.production_readiness_issues()),
    }


# Serve the SPA frontend locally if present (in Docker, Nginx serves it separately)
_FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
if _FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(_FRONTEND_DIR), html=True), name="frontend")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.SERVER_HOST, port=settings.SERVER_PORT, reload=settings.DEBUG)
