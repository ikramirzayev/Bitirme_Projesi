import os
import shutil
import subprocess
from pathlib import Path

from fastapi import APIRouter, Depends, Query

from app.core.deps import get_current_user
from app.rag.cve_lookup import NVD_API_KEY
from app.scanners.katana_scanner import KATANA_BIN

router = APIRouter(tags=["health"])

# These two "note" fields are our own static explanatory text (unlike the
# nmap/nuclei "version" strings and the Sublist3r path above, which are raw
# external-tool output and stay as-is in either language - translating a
# tool's own version banner or a filesystem path would be inaccurate, not
# helpful), so they get a real TR string instead of being left in English.
_NOTES = {
    "anthropic_api": {
        "en": "Required for AI analysis (/analyze). Set ANTHROPIC_API_KEY in your .env file.",
        "tr": "AI analizi (/analyze) için gereklidir. .env dosyanıza ANTHROPIC_API_KEY ekleyin.",
    },
    "nvd_cve_lookup": {
        "en": (
            "Optional. Works without an API key (NVD_API_KEY), just with a much "
            "lower rate limit (5 req/30s instead of 50 req/30s)."
        ),
        "tr": (
            "İsteğe bağlıdır. API anahtarı (NVD_API_KEY) olmadan da çalışır, "
            "sadece istek limiti çok daha düşük olur (50 istek/30sn yerine "
            "5 istek/30sn)."
        ),
    },
}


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


@router.get("/integrations", dependencies=[Depends(get_current_user)])
def integrations_status(lang: str = Query("en", pattern="^(en|tr)$")):
    return {
        "nmap": _tool_status("nmap", "--version"),
        "nuclei": _tool_status("nuclei", "-version"),
        "katana": _tool_status(KATANA_BIN, "-version"),
        "sublist3r": {
            "installed": SUBLIST3R_PATH.exists(),
            "path": str(SUBLIST3R_PATH) if SUBLIST3R_PATH.exists() else None,
        },
        "anthropic_api": {
            "configured": bool(os.environ.get("ANTHROPIC_API_KEY")),
            "note": _NOTES["anthropic_api"][lang],
        },
        "nvd_cve_lookup": {
            "configured": bool(NVD_API_KEY),
            "note": _NOTES["nvd_cve_lookup"][lang],
        },
    }
