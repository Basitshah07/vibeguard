"""VibeGuard API — full build: auth, projects, scanning, reports, dashboard."""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import get_settings
from .routers import auth, dashboard, projects, scans

settings = get_settings()

app = FastAPI(title="VibeGuard API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_url],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(projects.router)
app.include_router(scans.router)


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "vibeguard", "version": "1.0.0"}
