import copy

from fastapi import APIRouter, HTTPException, Depends, Query
from sqlalchemy.orm import Session

from app.agent.analyzer import analyze_scan_results
from app.routers.scan import scan_jobs, scan_jobs_lock
from app.db.database import get_db
from app.db import crud
from app.services.tr_translate import translate_analysis_to_turkish

router = APIRouter()


@router.post("/analyze/{job_id}")
def analyze_job(job_id: str, db: Session = Depends(get_db), lang: str = Query("en", pattern="^(en|tr)$")):
    with scan_jobs_lock:
        job = scan_jobs.get(job_id)

    if job is not None:
        if job["status"] != "finished":
            raise HTTPException(status_code=400, detail="The scan hasn't finished yet; it can't be analyzed.")
        scan_result = job["result"]
    else:
        record = crud.get_scan(db, job_id)
        if record is None:
            raise HTTPException(status_code=404, detail="This job_id was not found.")
        if record.status != "finished":
            raise HTTPException(status_code=400, detail="The scan hasn't finished yet; it can't be analyzed.")
        scan_result = record.result

    try:
        analysis = analyze_scan_results(scan_result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error during Claude analysis: {str(e)}")

    if job is not None:
        with scan_jobs_lock:
            scan_jobs[job_id]["analysis"] = analysis

    crud.save_analysis(db, job_id, analysis)

    # The database always keeps the English analysis (saved above) as the
    # single source of truth; a Turkish request only translates a copy of
    # it for this one response, the same on-demand approach used by the
    # Turkish PDF report and the scan-detail page.
    if lang == "tr":
        return translate_analysis_to_turkish(copy.deepcopy(analysis), [])
    return analysis