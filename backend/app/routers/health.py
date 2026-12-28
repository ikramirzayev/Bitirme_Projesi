import os
import shutil
import subprocess
from pathlib import Path

from fastapi import APIRouter

from app.rag.cve_lookup import NVD_API_KEY

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check():
    return {"status": "ok", "message": "Backend calisiyor"}


SUBLIST3R_PATH = (
    Path(__file__).resolve().parent.parent / "scanners" / "Sublist3r" / "sublist3r.py"
)


def _tool_status(binary: str, version_flag: str = "--version"):
    path = shutil.which(binary)
    if not path:
        return {"installed": False, "path": None, "version": None}
    version = None
    try:
        proc = subprocess.run(
            [binary, version_flag], capture_output=True, text=True, timeout=5
        )
        text = (proc.stdout or proc.stderr or "").strip()
        version = text.splitlines()[0] if text else None
    except Exception:
        pass
    return {"installed": True, "path": path, "version": version}


@router.get("/integrations")
def integrations_status():
    return {
        "nmap": _tool_status("nmap", "--version"),
        "nuclei": _tool_status("nuclei", "-version"),
        "sublist3r": {
            "installed": SUBLIST3R_PATH.exists(),
            "path": str(SUBLIST3R_PATH) if SUBLIST3R_PATH.exists() else None,
        },
        "anthropic_api": {
            "configured": bool(os.environ.get("ANTHROPIC_API_KEY")),
            "note": "Required for AI analysis (/analyze). Set ANTHROPIC_API_KEY in your .env file.",
        },
        "nvd_cve_lookup": {
            "configured": bool(NVD_API_KEY),
            "note": (
                "Optional. Works without an API key (NVD_API_KEY), just with a much "
                "lower rate limit (5 req/30s instead of 50 req/30s)."
            ),
        },
    }
