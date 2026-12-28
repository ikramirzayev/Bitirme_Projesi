import fnmatch
from urllib.parse import urlparse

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
            "takeover). Can ONLY be used against the exact target/scope this "
            "scan was authorized for - never a different host."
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


def is_target_authorized(url: str, meta: dict) -> bool:
    normalized_url = url if "://" in url else f"http://{url}"
    host = (urlparse(normalized_url).hostname or "").lower()

    mode = (meta or {}).get("mode", "lab")
    if mode != "real":
        return host in ("127.0.0.1", "localhost")

    if not (meta or {}).get("authorized"):
        return False

    scope = (meta or {}).get("scope") or {}
    include = scope.get("include") or []
    exclude = scope.get("exclude") or []

    main_target = (meta or {}).get("target", "")
    main_host = (urlparse(main_target if "://" in main_target else f"http://{main_target}").hostname or "").lower()

    if include:
        if not any(fnmatch.fnmatch(host, p) for p in include):
            return False
    elif main_host and not (host == main_host or host.endswith("." + main_host)):
        return False

    if exclude and any(fnmatch.fnmatch(host, p) for p in exclude):
        return False

    return True


def execute_tool(name: str, tool_input: dict, meta: dict | None = None) -> dict:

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
            if not is_target_authorized(target, meta):
                return {
                    "error": (
                        "Security: additional scans can only be run against "
                        "the target/scope this scan was authorized for."
                    )
                }
            return run_nuclei(target, tags=tool_input.get("tags"))

        return {"error": f"Unknown tool: {name}"}

    except Exception as e:
        return {"error": str(e)}