from app.rag.cve_lookup import lookup_cve
from app.scanners.nuclei_scanner import run_nuclei

TOOLS = [
    {
        "name": "lookup_cve",
        "description": (
            "Fetches the official description and CVSS score of a CVE ID from "
            "the NVD (National Vulnerability Database). Use it to get "
            "authoritative information when a CVE appears in the scan results "
            "or is suspected."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "The CVE ID to look up, e.g. CVE-2021-44228",
                },
                "neden": {
                    "type": "string",
                    "description": "Your reason for calling this tool right now - a short, concrete explanation",
                },
            },
            "required": ["cve_id", "neden"],
        },
    },
    {
        "name": "run_targeted_nuclei_scan",
        "description": (
            "Runs an additional scan against a specific target, focused with "
            "specific Nuclei tags. Use it when the data from the initial scan "
            "is insufficient or unclear and you want to dig deeper into a "
            "suspected vulnerability class (e.g. sqli, xss, exposed-panels, "
            "takeover). Can ONLY be used against targets in the isolated test "
            "environment (127.0.0.1/localhost)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "The URL to scan, e.g. http://127.0.0.1:8081",
                },
                "tags": {
                    "type": "string",
                    "description": "Comma-separated Nuclei tags, e.g. 'sqli,xss'",
                },
                "neden": {
                    "type": "string",
                    "description": "Your reason for calling this tool right now - a short, concrete explanation",
                },
            },
            "required": ["target", "tags", "neden"],
        },
    },
]


def execute_tool(name: str, tool_input: dict) -> dict:
    """Claude'un istedigi araci gercekten calistirir. Hata olursa programi
    coekertmez, Claude'un okuyabilecegi bir hata mesaji doner.

    'neden' alani sadece arayuzde agent'in gerekcesini gostermek icin var -
    gercek fonksiyonlar (lookup_cve, run_nuclei) bu parametreyi bilmiyor,
    o yuzden gercek cagridan once ayikliyoruz."""
    tool_input = dict(tool_input)
    tool_input.pop("neden", None)

    try:
        if name == "lookup_cve":
            result = lookup_cve(tool_input["cve_id"])
            if result is None:
                return {"not_found": True, "cve_id": tool_input["cve_id"]}
            return result

        if name == "run_targeted_nuclei_scan":
            target = tool_input.get("target", "")
            if not (
                target.startswith("http://127.0.0.1")
                or target.startswith("http://localhost")
            ):
                return {
                    "error": (
                        "Security: additional scans can only be run against "
                        "the isolated test environment (127.0.0.1/localhost)."
                    )
                }
            return run_nuclei(target, tags=tool_input.get("tags"))

        return {"error": f"Unknown tool: {name}"}

    except Exception as e:
        return {"error": str(e)}