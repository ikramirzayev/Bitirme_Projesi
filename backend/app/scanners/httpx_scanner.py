import os
import json
import subprocess
import uuid

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))


def _resolve_httpx_binary():
    userprofile = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    candidate = os.path.join(userprofile, "go", "bin", "httpx.exe")
    if os.path.exists(candidate):
        return candidate
    return "httpx"


HTTPX_BIN = _resolve_httpx_binary()


def parse_httpx_jsonl(jsonl_file):
    results = []
    if not os.path.exists(jsonl_file):
        return results

    with open(jsonl_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            veri = json.loads(line)
            results.append({
                "url": veri.get("url"),
                "status_code": veri.get("status_code"),
                "title": veri.get("title"),
                "webserver": veri.get("webserver"),
                "content_length": veri.get("content_length"),
                "technologies": veri.get("tech", []),
            })
    return results


def run_httpx(target, timeout_sec=30):
    output_file = os.path.join(CURRENT_DIR, f"httpx_output_{uuid.uuid4().hex}.jsonl")

    try:
        result = subprocess.run(
            [
                HTTPX_BIN,
                "-u", target,
                "-json",
                "-silent",
                "-td",
                "-title",
                "-sc",
                "-server",
                "-cl",
                "-timeout", str(timeout_sec),
                "-o", output_file,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec + 30,
        )
    except subprocess.TimeoutExpired:
        if os.path.exists(output_file):
            os.remove(output_file)
        return {"error": True, "message": "The httpx probe timed out."}
    except FileNotFoundError:
        return {
            "error": True,
            "message": "httpx binary not found. Install it from "
                       "github.com/projectdiscovery/httpx and ensure it is on PATH.",
        }

    if result.returncode != 0 and not os.path.exists(output_file):
        print(f"[httpx debug] target={target} returncode={result.returncode}")
        print(f"[httpx debug] stdout={result.stdout!r}")
        print(f"[httpx debug] stderr={result.stderr!r}")
        return {
            "error": True,
            "message": "An error occurred while running httpx.",
            "stderr": result.stderr,
        }

    parsed = parse_httpx_jsonl(output_file)

    if os.path.exists(output_file):
        os.remove(output_file)

    if not parsed:
        return {"error": True, "message": "httpx returned no data for this target (host may be down)."}

    probe = parsed[0]
    technologies = [{"technology": t, "versions": []} for t in (probe.get("technologies") or [])]

    return {
        "url": probe.get("url"),
        "status_code": probe.get("status_code"),
        "title": probe.get("title"),
        "webserver": probe.get("webserver"),
        "content_length": probe.get("content_length"),
        "technologies": technologies,
    }


if __name__ == "__main__":
    print(json.dumps(run_httpx("http://127.0.0.1:3000"), indent=2, ensure_ascii=False))
