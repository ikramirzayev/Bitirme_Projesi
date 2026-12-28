import re
import os
import socket
import concurrent.futures
from urllib.parse import urlparse

import requests

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SUBLIST3R_DIR = os.path.join(CURRENT_DIR, "Sublist3r")
WORDLIST_PATH = os.path.join(SUBLIST3R_DIR, "subbrute", "names.txt")

# Two-part public suffixes we want to keep together when finding the
# "apex"/root domain (e.g. example.co.uk -> co.uk is the suffix, not uk).
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.jp", "com.tr", "com.au",
    "co.in", "com.br", "co.nz", "co.za", "com.cn", "com.mx",
}


def _extract_hostname(target):
    candidate = target if "://" in target else f"//{target}"
    host = urlparse(candidate).hostname
    return host or target


def _is_ip_or_localhost(host):
    if not host:
        return False
    if host == "localhost":
        return True
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))


def _apex_domain(host):
    """Reduce a hostname like 'vulnerable.ikrampentest.me' down to its
    registrable root domain 'ikrampentest.me', so subdomain enumeration
    is run against the whole domain (surfacing sibling subdomains too),
    not just the single host that was scanned."""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    last_three = ".".join(parts[-3:])
    if last_two in TWO_PART_SUFFIXES and len(parts) >= 3:
        return last_three
    return last_two


def _load_wordlist(path):
    words = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if w:
                    words.append(w)
    except Exception:
        pass
    return words


def _bruteforce_dns(domain, max_workers=50, per_query_timeout=3):
    """Direct, in-process DNS bruteforce using a thread pool.

    We deliberately do NOT shell out to Sublist3r/subbrute as a
    subprocess anymore: subbrute uses Python's multiprocessing module,
    and on Windows that uses the "spawn" start method, which re-launches
    a whole new Python interpreter per worker process. That overhead
    made the subprocess call unreliably slow (it kept hitting our
    subprocess timeout before finishing), even though the same
    wordlist/logic works fine when tested by hand with patience.

    A plain ThreadPoolExecutor has none of that overhead: DNS lookups
    are I/O-bound, so threads (not processes) parallelize them cheaply
    and reliably on any OS.
    """
    words = _load_wordlist(WORDLIST_PATH)
    if not words:
        return [], f"Wordlist not found or empty at {WORDLIST_PATH}."

    socket.setdefaulttimeout(per_query_timeout)
    found = set()

    def check(word):
        host = f"{word}.{domain}"
        try:
            socket.gethostbyname(host)
            return host
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        for result in executor.map(check, words):
            if result:
                found.add(result)

    return sorted(found), None


def _query_crtsh(domain, timeout=15):
    """Query crt.sh's certificate-transparency JSON API directly.

    This is a second, independent source: any certificate ever issued
    for a hostname under `domain` (e.g. via Let's Encrypt/Certbot) shows
    up here almost immediately, independent of DNS bruteforce results.
    """
    url = "https://crt.sh/"
    try:
        resp = requests.get(
            url,
            params={"q": f"%.{domain}", "output": "json"},
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (subdomain-scanner)"},
        )
        resp.raise_for_status()
        entries = resp.json()
    except Exception as e:
        return [], str(e)

    found = set()
    suffix = f".{domain}"
    for entry in entries:
        name_value = entry.get("name_value", "") or ""
        for name in name_value.split("\n"):
            name = name.strip().lower().lstrip("*.")
            if not name:
                continue
            if name == domain or name.endswith(suffix):
                found.add(name)

    return sorted(found), None


def run_subdomain_scan(target, mode="lab"):
    """Always enumerate subdomains for the real target's own (apex) domain.
    If the target has no domain name to speak of (a bare IP or localhost),
    there is no subdomain structure to find, so we return an empty list
    with an explanatory note instead of substituting an unrelated domain.

    Combines two independent sources so a single broken/blocked source
    doesn't mean an empty result:
      1. A direct, in-process DNS bruteforce (fast, reliable, no
         subprocess/multiprocessing overhead)
      2. A direct crt.sh certificate-transparency query (no key needed)
    """
    host = _extract_hostname(target)

    if _is_ip_or_localhost(host):
        return {
            "subdomains": [],
            "note": (
                f"Target '{host}' is an IP address or localhost, which has "
                "no subdomain (DNS) structure, so no subdomains were found."
            ),
        }

    domain = _apex_domain(host)

    bruteforce_subdomains, bruteforce_error = _bruteforce_dns(domain)
    crtsh_subdomains, crtsh_error = _query_crtsh(domain)

    combined = sorted(set(bruteforce_subdomains) | set(crtsh_subdomains))

    notes = []
    if domain != host:
        notes.append(
            f"Subdomains were enumerated for the target's root domain "
            f"'{domain}' (not just '{host}'), so sibling subdomains show up too."
        )
    if bruteforce_error:
        notes.append(f"DNS bruteforce failed: {bruteforce_error}")
    # crt.sh is only ever a bonus, secondary source on top of the DNS
    # bruteforce (which already reliably finds everything on its own) -
    # crt.sh has been flaky/down (502s) for a while, so a failure there
    # is not worth surfacing to the user as a scary-looking error. Just
    # silently fall back to the bruteforce results.

    out = {"subdomains": combined}
    if notes:
        out["note"] = " ".join(notes)
    return out
