import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api.auth import router as auth_router
from app.api.health import router as health_router
from app.api.records import router as records_router
from app.api.security import audit as audit_router, grants as grants_router, security as security_router
from app.api.sharing import directory as directory_router, me as me_router, policies as policies_router
from app.api.sharing import share_requests as share_requests_router
from app.api.students import router as students_router
from app.api.users import router as users_router
from app.config import check_production_settings, settings, unsafe_settings
from app.middleware.request_logger import RequestLoggerMiddleware
from app.rate_limit import limiter
from app.services import audit_service, integrity_service
from app.services.errors import ServiceError

check_production_settings(settings)  # DEBUG=false + development secrets -> refuse to start
for problem in unsafe_settings(settings):
    logging.getLogger("app").warning("%s. Fine for local development only.", problem)


@asynccontextmanager
async def lifespan(app: FastAPI):
    jobs = []
    if settings.INTEGRITY_JOB_MINUTES > 0:
        jobs.append(asyncio.create_task(integrity_service.run_forever()))
    if audit_service.batching_enabled():
        jobs.append(asyncio.create_task(audit_service.run_forever()))
    yield
    for job in jobs:
        job.cancel()


app = FastAPI(
    title=f"{settings.APP_NAME} API",
    description="Blockchain-Integrated Smart Education Record Management",
    version="0.1.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail, **exc.extra})


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-Id", "X-Risk-Score", "X-L2-Tx", "X-Audit-Mode", "X-Latency-Ms"],
)

app.add_middleware(RequestLoggerMiddleware)

app.include_router(health_router)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(students_router)
app.include_router(records_router)
app.include_router(grants_router)
app.include_router(security_router)
app.include_router(audit_router)
app.include_router(share_requests_router)
app.include_router(me_router)
app.include_router(directory_router)
app.include_router(policies_router)
