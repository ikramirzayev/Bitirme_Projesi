from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.sql import func
from app.db.database import Base


class ScanRecord(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, index=True)
    target = Column(String, nullable=False)
    status = Column(String, nullable=False, default="running")

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    finished_at = Column(DateTime(timezone=True), nullable=True)

    result = Column(JSON, nullable=True)
    analysis = Column(JSON, nullable=True)


class AppSettings(Base):
    __tablename__ = "app_settings"

    id = Column(Integer, primary_key=True, default=1)

    default_nmap_profile = Column(String, nullable=False, default="deep")
    default_nuclei_severity = Column(
        JSON, nullable=False, default=lambda: ["low", "medium", "high", "critical"]
    )

    report_company_name = Column(String, nullable=True)
    report_prepared_by = Column(String, nullable=True)

    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())