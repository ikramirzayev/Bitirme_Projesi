from concurrent.futures import ThreadPoolExecutor, as_completed
from app.scanners.nmap_scanner import run_nmap
from app.scanners.subdomain_scanner import run_subdomain_scan
from app.scanners.tech_detector import run_tech_detection
from app.scanners.httpx_scanner import run_httpx
from app.scanners.nuclei_scanner import run_nuclei
from app.scanners.kesh1fg import run_kesh1fg
from app.scanners.katana_scanner import run_katana
import fnmatch
import json
import time
import requests

ALLOWED_MODES = {"lab", "real"}
ALLOWED_NMAP_PROFILES = {"quick", "standard", "deep"}
ALLOWED_NUCLEI_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}

DEFAULT_SETTINGS = {
    "mode": "lab",
    "tools": {
        "nmap": True,
        "subdomains": True,
        "tech": True,
        "nuclei": True,
        "kesh1fg": True,
        "katana": True,
    },
    "nmap_profile": "deep",
    "nuclei_severity": ["low", "medium", "high", "critical"],
    "scope": {
        "include": [],
        "exclude": [],
    },

    "authorized": False,
}


def _merge_settings(settings):
    merged = json.loads(json.dumps(DEFAULT_SETTINGS))
    if not settings:
        return merged
    if settings.get("mode"):
        merged["mode"] = settings["mode"]
    if settings.get("tools"):
        merged["tools"].update(settings["tools"])
    if settings.get("nmap_profile"):
        merged["nmap_profile"] = settings["nmap_profile"]
    if settings.get("nuclei_severity"):
        merged["nuclei_severity"] = settings["nuclei_severity"]
    if settings.get("scope"):
        merged["scope"].update(settings["scope"])
    if "authorized" in settings:
        merged["authorized"] = bool(settings["authorized"])
    return merged


def _apply_scope_filter(subdomains, scope):
    include = scope.get("include") or []
    exclude = scope.get("exclude") or []

    def is_included(s):
        if include and not any(fnmatch.fnmatch(s, p) for p in include):
            return False
        if exclude and any(fnmatch.fnmatch(s, p) for p in exclude):
            return False
        return True

    return [s for s in subdomains if is_included(s)]


def safe_run_nmap(target, profile, ports="3000,8081", top_ports=1000, host_timeout_sec=480):
    start = time.time()
    try:
        result = run_nmap(
            target, profile=profile, ports=ports, top_ports=top_ports,
            host_timeout_sec=host_timeout_sec,
        )
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] nmap: {time.time() - start:.1f}s")
    return result

def safe_run_nuclei(target, concurrency=50, severity=None, rate_limit=500, req_timeout=3, tags=None):
    start = time.time()
    try:
        result = run_nuclei(
            target, concurrency=concurrency, severity=severity,
            rate_limit=rate_limit, req_timeout=req_timeout, tags=tags,
        )
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] nuclei ({target}): {time.time() - start:.1f}s")
    return result

def safe_run_subdomain_scan(target="ikrampentest.me", mode="lab"):
    start = time.time()
    try:
        result = run_subdomain_scan(target, mode=mode)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] subdomain: {time.time() - start:.1f}s")
    return result


def _detect_scheme(target, timeout=5):
    if target.startswith("http://") or target.startswith("https://"):
        return target
    for scheme in ("https", "http"):
        try:
            requests.head(
                f"{scheme}://{target}", timeout=timeout, allow_redirects=True, verify=False
            )
            return f"{scheme}://{target}"
        except Exception:
            continue
    return f"https://{target}"

def safe_run_tech_detection(target):
    start = time.time()
    try:
        result = run_tech_detection(target)
    except (requests.exceptions.ConnectionError, ConnectionRefusedError):
        result = {
            "error": True,
            "message": f"'{target}' adresine ulasilamadi. Servis calismiyor olabilir "
                       f"(ornegin ilgili Docker container'i kapali).",
        }
    except requests.exceptions.Timeout:
        result = {
            "error": True,
            "message": f"'{target}' hedefi zaman asimina ugradi.",
        }
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] tech_detection ({target}): {time.time() - start:.1f}s")
    return result


def safe_run_kesh1fg(target):
    start = time.time()
    try:
        result = run_kesh1fg(target)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] kesh1fg ({target}): {time.time() - start:.1f}s")
    return result


def safe_run_katana(target, depth=2):
    start = time.time()
    try:
        result = run_katana(target, depth=depth)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] katana ({target}): {time.time() - start:.1f}s")
    return result


def safe_run_httpx(target):
    start = time.time()
    try:
        result = run_httpx(target)
    except Exception as e:
        result = {"error": True, "message": str(e)}
    print(f"[timing] httpx ({target}): {time.time() - start:.1f}s")
    return result


def _run_full_recon_lab(target, s, on_module_done):
    results = {}

    def mark_skipped(name, mesaj):
        results[name] = {"skipped": True, "message": mesaj}
        if on_module_done:
            on_module_done(name)

    with ThreadPoolExecutor(max_workers=8) as executor:
        future_to_name = {}

        if s["tools"]["nmap"]:
            future_to_name[executor.submit(safe_run_nmap, target, s["nmap_profile"], "3000,8081")] = "nmap"
        else:
            mark_skipped("nmap", "Nmap taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["nuclei"]:
            future_to_name[executor.submit(safe_run_nuclei, "http://127.0.0.1:3000", 15, s["nuclei_severity"])] = "nuclei_juice"
            future_to_name[executor.submit(safe_run_nuclei, "http://127.0.0.1:8081", 10, s["nuclei_severity"])] = "nuclei_dvwa"
        else:
            mark_skipped("nuclei_juice", "Nuclei taramasi kullanici tarafindan devre disi birakildi.")
            mark_skipped("nuclei_dvwa", "Nuclei taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["subdomains"]:
            # Lab mode's actual target is always localhost (127.0.0.1 /
            # the Docker ports), which has no real subdomains to find -
            # that would just show an empty list in the UI. Instead,
            # always run the subdomain scan against our real domain
            # (ikrampentest.me) so the lab-mode demo shows real data too,
            # independent of whatever literal lab target was entered.
            future_to_name[executor.submit(safe_run_subdomain_scan, "ikrampentest.me", "lab")] = "subdomains"
        else:
            mark_skipped("subdomains", "Subdomain taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["tech"]:
            future_to_name[executor.submit(safe_run_tech_detection, "localhost:3000")] = "tech_juice"
            future_to_name[executor.submit(safe_run_tech_detection, "localhost:8081")] = "tech_dvwa"
        else:
            mark_skipped("tech_juice", "Teknoloji tespiti kullanici tarafindan devre disi birakildi.")
            mark_skipped("tech_dvwa", "Teknoloji tespiti kullanici tarafindan devre disi birakildi.")

        if s["tools"].get("kesh1fg", True):
            future_to_name[executor.submit(safe_run_kesh1fg, "http://127.0.0.1:3000")] = "kesh1fg_juice"
            future_to_name[executor.submit(safe_run_kesh1fg, "http://127.0.0.1:8081")] = "kesh1fg_dvwa"
        else:
            mark_skipped("kesh1fg_juice", "Kesh1fg taramasi kullanici tarafindan devre disi birakildi.")
            mark_skipped("kesh1fg_dvwa", "Kesh1fg taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"].get("katana", True):
            future_to_name[executor.submit(safe_run_katana, "http://127.0.0.1:3000")] = "katana_juice"
            future_to_name[executor.submit(safe_run_katana, "http://127.0.0.1:8081")] = "katana_dvwa"
        else:
            mark_skipped("katana_juice", "Katana taramasi kullanici tarafindan devre disi birakildi.")
            mark_skipped("katana_dvwa", "Katana taramasi kullanici tarafindan devre disi birakildi.")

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
        "kesh1fg": {
            "juice_shop": results["kesh1fg_juice"],
            "dvwa": results["kesh1fg_dvwa"],
        },
        "katana": {
            "juice_shop": results["katana_juice"],
            "dvwa": results["katana_dvwa"],
        },
    }


# How many discovered subdomains to additionally run nuclei/tech/kesh1fg
# against, on top of the originally entered target. Capped so a noisy
# wordlist match (or a target with a huge number of real subdomains)
# can't blow up the scan's total runtime/concurrency.
MAX_CHAINED_SUBDOMAINS = 8

# Only subdomains whose first DNS label matches one of these actually have
# a real application behind them worth deep-scanning (tech/nuclei/kesh1fg).
CHAINED_SUBDOMAIN_PREFIXES = {"shop", "vulnerable"}


def _is_chainable_subdomain(hostname, apex_domain_suffix):
    label = hostname.split(".", 1)[0].lower()
    return label in CHAINED_SUBDOMAIN_PREFIXES


# The bare apex domain (and www.) has no real application behind it on
# this project's infra - no nginx server block is configured for it, so
# it always returns a Bad Gateway (this is expected/known, not a bug).
# Only the shop./vulnerable. subdomains have real apps. Running nuclei's
# full tag/severity sweep against the apex therefore wastes scan time
# for essentially no applicable findings, so it's skipped specifically
# for nuclei - tech-detection (httpx) and path-discovery (kesh1fg) still
# run there, since they're cheap and can still surface stray exposed
# files/endpoints nginx happens to serve at the apex.
NUCLEI_SKIP_BARE_APEX_HOSTS = {"ikrampentest.me", "www.ikrampentest.me"}


def _is_bare_apex_with_no_app(target):
    host = target.strip().lower()
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    host = host.split("/", 1)[0]
    return host in NUCLEI_SKIP_BARE_APEX_HOSTS


def _run_full_recon_real(target, s, on_module_done):
    results = {}

    def mark_skipped(name, mesaj):
        results[name] = {"skipped": True, "message": mesaj}
        if on_module_done:
            on_module_done(name)

    resolved_target = _detect_scheme(target)

    # Phase 1: nmap (host/IP-level - every subdomain here resolves to the
    # same server, so there's no point re-scanning ports per subdomain)
    # and the subdomain scan itself run concurrently, since neither one
    # depends on the other's output.
    with ThreadPoolExecutor(max_workers=4) as executor:
        future_to_name = {}

        if s["tools"]["nmap"]:
            # Scan the ports this project's infra actually uses, explicitly,
            # instead of a blind top-N sweep: AWS Security Group drops
            # packets for everything else ("filtered"), and filtered ports
            # are by far the slowest thing for nmap to scan (lots of
            # retries), which was blowing through the old 150s host-timeout
            # before nmap could report anything at all.
            # Real-mode nmap always uses the lighter "standard" profile
            # (-sV -T4, no NSE vuln scripts), regardless of whatever
            # profile is selected in settings: the "deep" profile's
            # --script vuln + --version-intensity 9 was taking well over
            # our host-timeout against a real target over the internet
            # (vulnerability detection is nuclei's job here anyway, not
            # nmap's).
            future_to_name[executor.submit(
                safe_run_nmap, target, "standard",
                "22,80,443,3000,8080,8081,8443", 200, 180,
            )] = "nmap"
        else:
            mark_skipped("nmap", "Nmap taramasi kullanici tarafindan devre disi birakildi.")

        if s["tools"]["subdomains"]:
            future_to_name[executor.submit(safe_run_subdomain_scan, target, "real")] = "subdomains"
        else:
            mark_skipped("subdomains", "Subdomain taramasi kullanici tarafindan devre disi birakildi.")

        for future in as_completed(future_to_name):
            name = future_to_name[future]
            results[name] = future.result()
            if on_module_done:
                on_module_done(name)

    if not results["subdomains"].get("skipped") and not results["subdomains"].get("error"):
        results["subdomains"]["subdomains"] = _apply_scope_filter(
            results["subdomains"]["subdomains"], s["scope"]
        )

    # Build the list of extra HTTP(S) hosts to chain into nuclei/tech/
    # kesh1fg: every subdomain the subdomain scanner found, besides the
    # target the user actually typed in (that one's always scanned too).
    extra_hosts = []
    if not results["subdomains"].get("skipped") and not results["subdomains"].get("error"):
        for sub in results["subdomains"].get("subdomains", []):
            if (
                sub
                and sub != target
                and sub not in extra_hosts
                and _is_chainable_subdomain(sub, target)
            ):
                extra_hosts.append(sub)
    extra_hosts = extra_hosts[:MAX_CHAINED_SUBDOMAINS]
    extra_resolved = {host: _detect_scheme(host) for host in extra_hosts}

    # Phase 2: nuclei / tech-detection(httpx) / path-discovery(kesh1fg)
    # against the originally entered target AND every discovered subdomain,
    # so a subdomain like shop./vulnerable. actually gets looked at instead
    # of only ever the literal string the user typed in.
    pool_size = max(4, 4 * (1 + len(extra_hosts)))
    with ThreadPoolExecutor(max_workers=pool_size) as executor:
        future_to_name = {}

        def submit_nuclei(name, host_target):
            if not s["tools"]["nuclei"]:
                mark_skipped(name, "Nuclei taramasi kullanici tarafindan devre disi birakildi.")
                return
            # Kept deliberately narrow for real-mode: the previous 17-tag
            # list matched thousands of templates per host and was blowing
            # through the 10-minute subprocess timeout without finishing
            # (especially against ikrampentest.me's apex, which returns a
            # Bad Gateway and makes many templates hang until their
            # per-request timeout). This smaller, high-signal set still
            # demonstrates real findings but actually completes.
            real_mode_tags = "default-login,exposure,misconfig,takeover,cve,panel"
            # Deliberately NOT adding "info" severity here: those findings
            # (missing security headers, cookie flags, etc.) cluttered the
            # results too much for the demo - just low/medium/high/critical
            # from the user's settings (default: all four).
            real_mode_severity = list(s["nuclei_severity"] or [])
            # A middle ground: faster than the 20/80 that proved safe but
            # slow, lighter than the 40/150 that overloaded the VPS enough
            # to OOM-crash the Juice Shop container. A 2GB swapfile was
            # added on the VPS since then as a safety net against another
            # OOM crash, so this can push a bit harder than 20/80 while
            # still being noticeably gentler than the setting that crashed
            # it. req_timeout was originally pushed down to 3s so a
            # hung/slow path gets abandoned faster instead of eating the
            # full budget, but 3s proved too tight when 2-3 hosts are
            # scanned concurrently over real internet latency: a probe
            # that would normally succeed can silently time out just from
            # momentary congestion, which reads as "no finding" even
            # though the thing being checked for (e.g. an exposed
            # /metrics endpoint) is definitely there - confirmed by hand
            # on shop.ikrampentest.me after a run that reported zero
            # findings for it. Bumped to 4s as a small, low-risk margin
            # against that specific kind of false negative.
            future_to_name[executor.submit(
                safe_run_nuclei, host_target, 30, real_mode_severity, 120, 4, real_mode_tags,
            )] = name

        def submit_tech(name, host_target):
            if not s["tools"]["tech"]:
                mark_skipped(name, "Teknoloji tespiti kullanici tarafindan devre disi birakildi.")
                return
            future_to_name[executor.submit(safe_run_httpx, host_target)] = name

        def submit_kesh(name, host_target):
            if not s["tools"].get("kesh1fg", True):
                mark_skipped(name, "Kesh1fg taramasi kullanici tarafindan devre disi birakildi.")
                return
            future_to_name[executor.submit(safe_run_kesh1fg, host_target)] = name

        def submit_katana(name, host_target):
            if not s["tools"].get("katana", True):
                mark_skipped(name, "Katana taramasi kullanici tarafindan devre disi birakildi.")
                return
            future_to_name[executor.submit(safe_run_katana, host_target)] = name

        # If the apex has no real app behind it, nuclei_target is marked
        # skipped in the RESULTS right away (so the "Security Findings"
        # card shows the explanation immediately), but the progress
        # SIGNAL (on_module_done) for it is deliberately deferred until
        # every other nuclei run in this phase (including the chained
        # shop./vulnerable. subdomains) has also finished. Firing it
        # immediately made the fixed "Vulnerability Scan (Nuclei)"
        # checklist item flip to "Completed" within a second or two,
        # while the real nuclei work against shop./vulnerable. was still
        # running for minutes in the background - confusingly implying
        # nuclei was done when it very much wasn't.
        nuclei_target_done_deferred = False
        if s["tools"]["nuclei"] and _is_bare_apex_with_no_app(target):
            results["nuclei_target"] = {
                "skipped": True,
                "message": (
                    "Nuclei bu hedef icin atlandi: apex alan adinin (ikrampentest.me) "
                    "arkasinda gercek bir uygulama yok (nginx'te bu alan adi icin "
                    "sunucu bloğu tanimli degil, bu yuzden hep Bad Gateway doner). "
                    "Gercek uygulamalar shop./vulnerable. subdomain'lerinde, onlar "
                    "zaten ayrica taraniyor."
                ),
            }
            nuclei_target_done_deferred = True
        else:
            submit_nuclei("nuclei_target", resolved_target)
        submit_tech("tech_target", resolved_target)
        submit_kesh("kesh1fg_target", resolved_target)
        submit_katana("katana_target", resolved_target)

        for host in extra_hosts:
            host_resolved = extra_resolved[host]
            submit_nuclei(f"nuclei_sub::{host}", host_resolved)
            submit_tech(f"tech_sub::{host}", host_resolved)
            submit_kesh(f"kesh1fg_sub::{host}", host_resolved)
            submit_katana(f"katana_sub::{host}", host_resolved)

        for future in as_completed(future_to_name):
            name = future_to_name[future]
            results[name] = future.result()
            if on_module_done:
                on_module_done(name)

        # Now that every real nuclei run in this phase (target, if any,
        # plus every chained subdomain) has actually finished, it's safe
        # to signal that the "Nuclei" checklist item is done too.
        if nuclei_target_done_deferred and on_module_done:
            on_module_done("nuclei_target")

    nuclei_subdomains = {}
    tech_subdomains = {}
    kesh1fg_subdomains = {}
    katana_subdomains = {}
    for host in extra_hosts:
        nuclei_subdomains[host] = results.get(f"nuclei_sub::{host}")
        tech_subdomains[host] = results.get(f"tech_sub::{host}")
        kesh1fg_subdomains[host] = results.get(f"kesh1fg_sub::{host}")
        katana_subdomains[host] = results.get(f"katana_sub::{host}")

    return {
        "nmap": results["nmap"],
        "subdomains": results["subdomains"],
        "technologies": {"target": results["tech_target"], "subdomains": tech_subdomains},
        "nuclei": {"target": results["nuclei_target"], "subdomains": nuclei_subdomains},
        "kesh1fg": {"target": results["kesh1fg_target"], "subdomains": kesh1fg_subdomains},
        "katana": {"target": results["katana_target"], "subdomains": katana_subdomains},
    }


def run_full_recon(target, on_module_done=None, settings=None):
    s = _merge_settings(settings)

    if s["mode"] == "real":
        result = _run_full_recon_real(target, s, on_module_done)
    else:
        result = _run_full_recon_lab(target, s, on_module_done)

    result["_meta"] = {
        "mode": s["mode"],
        "target": target,
        "scope": s["scope"],
        "authorized": s["authorized"],
    }
    return result


def modules_for_mode(mode):
    if mode == "real":
        return ["nmap", "nuclei_target", "subdomains", "tech_target", "kesh1fg_target", "katana_target"]
    return [
        "nmap", "nuclei_juice", "nuclei_dvwa", "subdomains",
        "tech_juice", "tech_dvwa", "kesh1fg_juice", "kesh1fg_dvwa",
        "katana_juice", "katana_dvwa",
    ]


if __name__ == "__main__":
    print(json.dumps(run_full_recon("127.0.0.1"), indent=2, ensure_ascii=False))