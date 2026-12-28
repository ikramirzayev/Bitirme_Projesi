import json
import re

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

MAX_CVE_LOOKUPS = 5


def extract_cve_ids(scan_data: dict) -> list[str]:
    raw_text = json.dumps(scan_data, ensure_ascii=False)
    found = CVE_PATTERN.findall(raw_text)
    unique = []
    for cve in found:
        cve_upper = cve.upper()
        if cve_upper not in unique:
            unique.append(cve_upper)
    return unique[:MAX_CVE_LOOKUPS]


def enrich_with_cve_data(scan_data: dict) -> str:
    from app.rag.cve_lookup import lookup_cve

    cve_ids = extract_cve_ids(scan_data)
    if not cve_ids:
        return ""

    blocks = []
    for cve_id in cve_ids:
        record = lookup_cve(cve_id)
        if record is None:
            continue
        blocks.append(
            f"- {record['cve_id']} "
            f"(CVSS: {record['cvss_score']} / {record['cvss_severity']}): "
            f"{record['description']}"
        )

    if not blocks:
        return ""

    return (
        "Below are the official NVD (National Vulnerability Database) records "
        "for the CVE IDs that appear in the scan results. This information is "
        "a reliable, up-to-date source - cite these official descriptions and "
        "the CVSS score in the relevant findings' 'neden_onemli' field:\n\n"
        + "\n".join(blocks)
    )