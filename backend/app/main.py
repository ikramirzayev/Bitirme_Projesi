from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import ALLOWED_ORIGINS, APP_TITLE, APP_VERSION
from app.core.deps import get_current_user
from app.routers import auth, health, scan, analyze, vulnerabilities, settings
from app.db.database import Base, engine
from app.db import models

Base.metadata.create_all(bind=engine)
app = FastAPI(
    title=APP_TITLE,
    description="An API that performs automated reconnaissance on target "
                 "systems and interprets the findings with AI.",
    version=APP_VERSION,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# /auth/login kimlik dogrulamasiz, geri kalan her sey tek-admin oturumu
# gerektiriyor (/health hariç - canli/health-check ucu hep acik kalsin).
app.include_router(auth.router)
app.include_router(health.router)
app.include_router(scan.router, dependencies=[Depends(get_current_user)])
app.include_router(analyze.router, dependencies=[Depends(get_current_user)])
app.include_router(vulnerabilities.router, dependencies=[Depends(get_current_user)])
app.include_router(settings.router, dependencies=[Depends(get_current_user)])