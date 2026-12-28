from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import ALLOWED_ORIGINS, APP_TITLE, APP_VERSION
from app.routers import health, scan, analyze, vulnerabilities, settings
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

app.include_router(health.router)
app.include_router(scan.router)
app.include_router(analyze.router)
app.include_router(vulnerabilities.router)
app.include_router(settings.router)