import os
import json
import subprocess
import uuid

from app.finding_explanations import explain_finding

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))


def parse_nuclei_jsonl(jsonl_file):
    findings = []
    if not os.path.exists(jsonl_file):
        return findings

    with open(jsonl_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            veri = json.loads(line)
            findings.append({
                "template_id": veri.get("template-id"),
                "name": veri.get("info", {}).get("name"),
                "severity": veri.get("info", {}).get("severity"),
                "matched_at": veri.get("matched-at"),
                "aciklama": explain_finding(veri.get("info", {}).get("tags")),
            })
    return findings


def run_nuclei(target, concurrency=50, tags=None, severity=None):
    output_file = os.path.join(CURRENT_DIR, f"nuclei_output_{uuid.uuid4().hex}.jsonl")
    tags_to_use = tags or "exposure,misconfig,default-login,xss,sqli,takeover,config,backup,debug"

    if severity:
        severity_to_use = ",".join(severity) if isinstance(severity, (list, tuple, set)) else severity
    else:
        severity_to_use = "low,medium,high,critical"

    try:
        result = subprocess.run(
            [
                "nuclei",
                "-u", target,
                "-ni",
                "-duc",
                "-mhe", "0",
                "-c", str(concurrency),
                "-rl", "500",
                "-timeout", "3",
                "-tags", tags_to_use,
                "-severity", severity_to_use,
                "-jsonl",
                "-o", output_file,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,  # nuclei hicbir sebeple sonsuza kadar takili kalmasin
        )
    except subprocess.TimeoutExpired:
        if os.path.exists(output_file):
            os.remove(output_file)
        return {
            "error": True,
            "message": "The Nuclei scan timed out (did not finish within 180 seconds).",
            "stderr": "",
        }

    if result.returncode != 0:
        return {
            "error": True,
            "message": "An error occurred while running Nuclei.",
            "stderr": result.stderr,
        }

    findings = parse_nuclei_jsonl(output_file)

    if os.path.exists(output_file):
        os.remove(output_file)

    return {
        "target": target,
        "findings": findings,
        "count": len(findings),
    }


if __name__ == "__main__":
    print(json.dumps(run_nuclei("http://127.0.0.1:3000"), indent=2, ensure_ascii=False))