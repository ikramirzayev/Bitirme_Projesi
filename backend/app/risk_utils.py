SEVERITY_TR = {
    "info": "bilgi",
    "low": "dusuk",
    "medium": "orta",
    "high": "yuksek",
    "critical": "kritik",
}

def severity_to_tr(sev):
    return SEVERITY_TR.get((sev or "").lower(), sev)