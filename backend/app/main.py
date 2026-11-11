from fastapi import FastAPI
from backend.app.core.config import settings
from backend.app.core.logging import setup_logging
from backend.app.api.v1.health import router as health_router

logger = setup_logging()

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-powered cybersecurity and threat intelligence platform"
)

app.include_router(
    health_router,
    prefix=settings.API_V1_PREFIX,
    tags=["Health"]
)


@app.get("/")
async def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "message": "Sentinel X API is operational"
    }