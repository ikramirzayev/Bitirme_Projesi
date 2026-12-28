import os
import json
import subprocess
import uuid

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))


def _resolve_katana_binary():
    # Same "go install"-on-Windows resolution trick used by httpx_scanner.py -
    # Go binaries installed via `go install .../katana/cmd/katana@latest`
    # land in %USERPROFILE%\go\bin, which usually isn't on PATH.
    userprofile = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    candidate = os.path.join(userprofile, "go", "bin", "katana.exe")
    if os.path.exists(candidate):
        return candidate
    return "katana"


KATANA_BIN = _resolve_katana_binary()


def parse_katana_jsonl(jsonl_file):
    endpoints = []
    if not os.path.exists(jsonl_file):
        return endpoints

    with open(jsonl_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                veri = json.loads(line)
            except json.JSONDecodeError:
                continue
            # Katana's jsonl schema nests the crawled URL under "request" in
            # current versions, but older/edge builds have been seen to emit
            # it flat - cover both so a version difference doesn't silently
            # produce an empty list.
            req = veri.get("request") or veri
            endpoint = req.get("endpoint") or veri.get("endpoint") or veri.get("url")
            if not endpoint:
                continue
            endpoints.append({
                "url": endpoint,
                "method": req.get("method") or "GET",
                "source": req.get("source"),
                "tag": req.get("tag"),
            })
    return endpoints


def run_katana(target, depth=2, concurrency=10, timeout_sec=60, max_urls=300):
    output_file = os.path.join(CURRENT_DIR, f"katana_output_{uuid.uuid4().hex}.jsonl")

    try:
        subprocess.run(
            [
                KATANA_BIN,
                "-u", target,
                "-depth", str(depth),
                "-c", str(concurrency),
                "-silent",
                "-jsonl",
                "-o", output_file,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        # A crawl that is cut off mid-run has still written every endpoint
        # it found before the timeout to -o - that partial list is more
        # useful to show than discarding it, so fall through to parsing
        # instead of treating this as a hard error.
        pass
    except FileNotFoundError:
        return {
            "error": True,
            "message": "katana binary not found. Install it from "
                       "github.com/projectdiscovery/katana and ensure it is on PATH.",
        }

    endpoints = parse_katana_jsonl(output_file)

    if os.path.exists(output_file):
        os.remove(output_file)

    # Katana can list the same endpoint more than once (once per place it
    # was linked from) - dedupe while keeping first-seen order.
    seen = set()
    unique = []
    for e in endpoints:
        if e["url"] in seen:
            continue
        seen.add(e["url"])
        unique.append(e)

    truncated = len(unique) > max_urls
    unique = unique[:max_urls]

    return {
        "target": target,
        "endpoints": unique,
        "count": len(unique),
        "truncated": truncated,
    }


if __name__ == "__main__":
    print(json.dumps(run_katana("http://127.0.0.1:3000"), indent=2, ensure_ascii=False))
