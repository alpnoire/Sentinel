from fastapi import FastAPI

from backend.app.core.config import settings
from backend.app.core.logging import setup_logging
from backend.app.api.v1.health import router as health_router
from backend.app.api.v1.security_events import router as security_events_router
from backend.app.api.v1.detections import router as detections_router
from backend.app.api.v1.network_behavior import router as network_behavior_router

logger = setup_logging()

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-assisted cybersecurity monitoring and threat intelligence platform",
)

app.include_router(
    health_router,
    prefix=settings.API_V1_PREFIX,
    tags=["Health"],
)
app.include_router(
    security_events_router,
    prefix=settings.API_V1_PREFIX,
    tags=["Security Events"],
)
app.include_router(
    detections_router,
    prefix=f"{settings.API_V1_PREFIX}/detections",
    tags=["Detection Engine"],
)
app.include_router(
    network_behavior_router,
    prefix=f"{settings.API_V1_PREFIX}/analytics",
    tags=["Network Behaviour"],
)


@app.get("/")
async def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "message": "Sentinel X API is operational",
        "docs": "/docs",
    }
