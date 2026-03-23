"""SOC Phishing Triage Workbench — FastAPI application entry point."""
from __future__ import annotations
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from app.api.routes.cases import router as cases_router
from app.api.routes.exports import router as exports_router
from app.api.routes.pages import router as pages_router
from app.api.routes.enrichment import router as enrichment_router
from app.core.config import get_settings
from app.core.database import init_db
from app.core.logging import configure_logging, get_logger

configure_logging()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.ensure_dirs()
    await init_db()
    logger.info("app_started", env=settings.app_env, port=settings.app_port)
    yield
    logger.info("app_shutdown")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SOC Phishing Triage Workbench",
        version="1.0.0",
        docs_url="/api/docs" if settings.is_development else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    # Static files
    static_dir = Path(__file__).parent / "static"
    static_dir.mkdir(exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    # Routers
    app.include_router(pages_router)
    app.include_router(cases_router)
    app.include_router(exports_router)
    app.include_router(enrichment_router)

    templates = Jinja2Templates(directory="app/templates")

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        return templates.TemplateResponse(request, "error.html",
            {"status_code": 404, "message": "Page not found."}, status_code=404)

    @app.exception_handler(500)
    async def server_error(request: Request, exc):
        logger.error("unhandled_error", path=request.url.path)
        return templates.TemplateResponse(request, "error.html",
            {"status_code": 500, "message": "Internal server error."},
            status_code=500)

    return app


app = create_app()
