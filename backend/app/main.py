"""Main FastAPI application for SpamGuard v3."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.api.routes_analytics import router as analytics_router
from backend.app.api.routes_health import router as health_router
from backend.app.api.routes_history import router as history_router
from backend.app.api.routes_links import router as links_router
from backend.app.api.routes_model import router as model_router
from backend.app.api.routes_predict import router as predict_router
from backend.app.core.config import ROOT_DIR, Settings, get_settings
from backend.app.core.logging import setup_logging
from backend.app.core.security import SecurityMiddleware, SlidingWindowRateLimiter
from backend.app.database.db import init_db_manager
from backend.app.ml.model_loader import load_model_bundle

FRONTEND_DIR = ROOT_DIR / "frontend"
PAGES_DIR = FRONTEND_DIR / "pages"
ASSETS_DIR = FRONTEND_DIR / "assets"

PAGE_ROUTES = {
    "/": "index.html",
    "/detect": "detect.html",
    "/batch-scan": "batch-scan.html",
    "/analytics": "analytics.html",
    "/link-inspector": "link-inspector.html",
    "/model-data": "model-data.html",
    "/how-it-works": "how-it-works.html",
    "/about": "about.html",
}


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or get_settings()
    logger = setup_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        init_db_manager(settings.database_path)
        bundle = load_model_bundle(settings.model_path, settings.model_metadata_path)
        app_instance.state.model_bundle = bundle
        app_instance.state.settings = settings
        logger.info(
            "SpamGuard backend started",
            extra={
                "extra_fields": {
                    "version": settings.app_version,
                    "model_version": bundle.model_version,
                }
            },
        )
        yield

    application = FastAPI(
        title="SpamGuard API",
        version=settings.app_version,
        description="AI-Powered Spam, Scam & Phishing Detection Platform",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )
    limiter = SlidingWindowRateLimiter(
        max_requests=settings.rate_limit_requests_per_minute,
        window_seconds=60,
    )
    application.add_middleware(
        SecurityMiddleware,
        max_body_bytes=settings.max_request_body_bytes,
        rate_limiter=limiter,
    )

    application.include_router(health_router)
    application.include_router(predict_router)
    application.include_router(history_router)
    application.include_router(analytics_router)
    application.include_router(model_router)
    application.include_router(links_router)

    if ASSETS_DIR.exists():
        application.mount("/assets", StaticFiles(directory=str(ASSETS_DIR)), name="assets")

    def _serve_page(filename: str) -> FileResponse:
        page_path = (PAGES_DIR / filename).resolve()
        if PAGES_DIR.resolve() not in page_path.parents or not page_path.exists():
            raise HTTPException(status_code=404, detail="Frontend page not found.")
        return FileResponse(path=str(page_path), media_type="text/html; charset=utf-8")

    for route_path, html_file in PAGE_ROUTES.items():
        def make_handler(fname: str):
            def page_handler() -> FileResponse:
                return _serve_page(fname)
            return page_handler

        application.add_api_route(
            route_path,
            make_handler(html_file),
            methods=["GET"],
            include_in_schema=False,
        )

    return application


app = create_app()
