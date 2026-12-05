"""Compatibility entrypoint exposing SpamGuard v3 FastAPI app for `uvicorn api:app`."""
from backend.app.main import app, create_app

__all__ = ["app", "create_app"]
