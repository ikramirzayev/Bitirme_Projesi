from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional, List

from app.db.database import get_db
from app.db import crud
from app.scanners.orchestrator import ALLOWED_NMAP_PROFILES, ALLOWED_NUCLEI_SEVERITIES

router = APIRouter()


class SettingsUpdate(BaseModel):
    default_nmap_profile: Optional[str] = None
    default_nuclei_severity: Optional[List[str]] = None
    report_company_name: Optional[str] = None
    report_prepared_by: Optional[str] = None


def _serialize(record):
    return {
        "default_nmap_profile": record.default_nmap_profile,
        "default_nuclei_severity": record.default_nuclei_severity,
        "report_company_name": record.report_company_name,
        "report_prepared_by": record.report_prepared_by,
    }


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)):
    record = crud.get_or_create_app_settings(db)
    return _serialize(record)


@router.put("/settings")
def update_settings(body: SettingsUpdate, db: Session = Depends(get_db)):
    if body.default_nmap_profile and body.default_nmap_profile not in ALLOWED_NMAP_PROFILES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid default_nmap_profile: '{body.default_nmap_profile}'. "
                   f"Must be one of {sorted(ALLOWED_NMAP_PROFILES)}.",
        )
    if body.default_nuclei_severity:
        invalid = [s for s in body.default_nuclei_severity if s not in ALLOWED_NUCLEI_SEVERITIES]
        if invalid:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid default_nuclei_severity value(s): {invalid}. "
                       f"Must be a subset of {sorted(ALLOWED_NUCLEI_SEVERITIES)}.",
            )

    record = crud.update_app_settings(
        db,
        default_nmap_profile=body.default_nmap_profile,
        default_nuclei_severity=body.default_nuclei_severity,
        report_company_name=body.report_company_name,
        report_prepared_by=body.report_prepared_by,
    )
    return _serialize(record)
