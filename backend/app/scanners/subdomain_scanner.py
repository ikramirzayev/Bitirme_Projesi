import subprocess
import os
import sys
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SUBLIST3R_DIR = os.path.join(CURRENT_DIR, "Sublist3r")
def parse_sublist3r_output(raw_output):

    lines = raw_output.split("\n")
    baslangic = None
    for i, line in enumerate(lines):
        if "Total Unique Subdomains Found" in line:
            baslangic = i + 1   
            break

    if baslangic is None:
        return []


    subdomains = [line.strip() for line in lines[baslangic:] if line.strip()]
    return subdomains


def run_subdomain_scan(target):
    result = subprocess.run(
        [sys.executable, "sublist3r.py", "-d", "yahoo.com"],
        cwd=SUBLIST3R_DIR,
        capture_output=True,
        text=True,
    )#komutun ciktisini alir

    if result.returncode != 0:
        return {
            "error": True,
            "message": "Sublist3r returned an error.",
            "stderr": result.stderr,
        }
    subdomains = parse_sublist3r_output(result.stdout)#Parse olunmus

    return {
    "subdomains": subdomains,
    "note": "Since the local test environment (localhost) has no concept of "
            "subdomains, this module is run in PASSIVE (OSINT-only) demo mode "
            "against the 'yahoo.com' domain, which has a real and rich "
            "subdomain structure.",
}