"""Version 1 API router aggregation."""

from fastapi import APIRouter

from app.api.v1.endpoints.ai_assistant import router as ai_assistant_router
from app.api.v1.endpoints.assessment import router as assessment_router
from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.automation import router as automation_router
from app.api.v1.endpoints.correlation import router as correlation_router
from app.api.v1.endpoints.cti import router as cti_router
from app.api.v1.endpoints.dashboard import router as dashboard_router
from app.api.v1.endpoints.demo_dataset import router as demo_dataset_router
from app.api.v1.endpoints.events import router as events_router
from app.api.v1.endpoints.forensics import router as forensics_router
from app.api.v1.endpoints.health import router as health_router
from app.api.v1.endpoints.integrations import router as integrations_router
from app.api.v1.endpoints.ml import router as ml_router
from app.api.v1.endpoints.organizations import router as organizations_router
from app.api.v1.endpoints.reports import router as reports_router
from app.api.v1.endpoints.soc import router as soc_router
from app.api.v1.endpoints.storage import router as storage_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(organizations_router)
api_router.include_router(dashboard_router)
api_router.include_router(demo_dataset_router)
api_router.include_router(events_router)
api_router.include_router(correlation_router)
api_router.include_router(soc_router)
api_router.include_router(forensics_router)
api_router.include_router(integrations_router)
api_router.include_router(ml_router)
api_router.include_router(cti_router)
api_router.include_router(assessment_router)
api_router.include_router(ai_assistant_router)
api_router.include_router(automation_router)
api_router.include_router(reports_router)
api_router.include_router(storage_router)
