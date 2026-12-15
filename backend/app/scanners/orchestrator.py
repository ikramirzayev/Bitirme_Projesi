from concurrent.futures import ThreadPoolExecutor, as_completed
from app.scanners.nmap_scanner import run_nmap
from app.scanners.subdomain_scanner import run_subdomain_scan
from app.scanners.tech_detector import run_tech_detection
from app.scanners.nuclei_scanner import run_nuclei
import fnmatch
import json
import time

DEFAULT_SETTINGS = {
    "tools": {
        "nmap": True,
        "subdomains": True,
        "tech": True,
        "nuclei": True,
    },
    "nmap_profile": "deep",  # hizli / standart / derin
    "nuclei_severity": ["low", "medium", "high", "critical"],
    "scope": {
        "include": [],  # bos ise hepsi dahil
        "exclude": [],
    },
}


def _merge_settings(settings):
    """Kullanicidan gelen settings eksik/kismi olabilir - varsayilanlarla birlestiriyoruz."""
    merged = json.loads(json.dumps(DEFAULT_SETTINGS))  # derin kopya
    if not settings:
        return merged
    if settings.get("tools"):
        merged["tools"].update(settings["tools"])
    if settings.get("nmap_profile"):
        merged["nmap_profile"] = settings["nmap_profile"]
    if settings.get("nuclei_severity"):
        merged["nuclei_severity"] = settings["nuclei_severity"]
    if settings.get("scope"):
        merged["scope"].update(settings["scope"])
    return merged


def _apply_scope_filter(subdomains, scope):
    """In-scope/out-of-scope kurallarini (wildcard destekli) subdomain listesine uygular."""
    include = scope.get("include") or []
    exclude = scope.get("exclude") or []

    def is_included(s):
        if include and not any(fnmatch.fnmatch(s, p) for p in include):
            return False
        if exclude and any(fnmatch.fnmatch(s, p) for p in exclude):
            return False
        return True

    return [s for s in subdomains if is_included(s)]


def safe_run_nmap(target, profile):
    start = time.time()
    try:
        result = run_nmap(target, profile=profile)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] nmap: {time.time() - start:.1f}s")
    return result

def safe_run_nuclei(target, concurrency=50, severity=None):
    start = time.time()
    try:
        result = run_nuclei(target, concurrency=concurrency, severity=severity)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] nuclei ({target}): {time.time() - start:.1f}s")
    return result

def safe_run_subdomain_scan(target):
    start = time.time()
    try:
        result = run_subdomain_scan(target)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] subdomain: {time.time() - start:.1f}s")
    return result

def safe_run_tech_detection(target):
    start = time.time()
    try:
        result = run_tech_detection(target)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] tech_detection ({target}): {time.time() - start:.1f}s")
    return result


def run_full_recon(target, on_module_done=None, settings=None):
    s = _merge_settings(settings)
    results = {}

    def mark_skipped(name, mesaj):
        results[name] = {"skipped": True, "message": mesaj}
        if on_module_done:
            on_module_done(name)

    with ThreadPoolExecutor(max_workers=6) as executor:
        future_to_name = {}

        if s["tools"]["nmap"]:
            future_to_name[executor.submit(safe_run_nmap, target, s["nmap_profile"])] = "nmap"
        else:
            mark_skipped("nmap", "Nmap taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["nuclei"]:
            future_to_name[executor.submit(safe_run_nuclei, "http://127.0.0.1:3000", 50, s["nuclei_severity"])] = "nuclei_juice"
            future_to_name[executor.submit(safe_run_nuclei, "http://127.0.0.1:8081", 10, s["nuclei_severity"])] = "nuclei_dvwa"
        else:
            mark_skipped("nuclei_juice", "Nuclei taramasi kullanici tarafindan devre disi birakildi.")
            mark_skipped("nuclei_dvwa", "Nuclei taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["subdomains"]:
            future_to_name[executor.submit(safe_run_subdomain_scan, target)] = "subdomains"
        else:
            mark_skipped("subdomains", "Subdomain taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["tech"]:
            future_to_name[executor.submit(safe_run_tech_detection, "localhost:3000")] = "tech_juice"
            future_to_name[executor.submit(safe_run_tech_detection, "localhost:8081")] = "tech_dvwa"
        else:
            mark_skipped("tech_juice", "Teknoloji tespiti kullanici tarafindan devre disi birakildi.")
            mark_skipped("tech_dvwa", "Teknoloji tespiti kullanici tarafindan devre disi birakildi.")

        for future in as_completed(future_to_name):
            name = future_to_name[future]
            results[name] = future.result()
            if on_module_done:
                on_module_done(name)

    if not results["subdomains"].get("skipped") and not results["subdomains"].get("error"):
        results["subdomains"]["subdomains"] = _apply_scope_filter(
            results["subdomains"]["subdomains"], s["scope"]
        )

    return {
        "nmap": results["nmap"],
        "subdomains": results["subdomains"],
        "technologies": {
            "juice_shop": results["tech_juice"],
            "dvwa": results["tech_dvwa"],
        },
        "nuclei": {
            "nuclei_juice": results["nuclei_juice"],
            "nuclei_dvwa": results["nuclei_dvwa"],
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_full_recon("127.0.0.1"), indent=2, ensure_ascii=False))