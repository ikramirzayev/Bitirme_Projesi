import time
import random
import string
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

requests.packages.urllib3.disable_warnings()

COMMON_PATHS = [
    "admin", "administrator", "admin.php", "admin/login", "login",
    "wp-admin", "wp-login.php", "phpmyadmin", "dashboard", "panel",
    "cpanel", "manager", "console",
    ".git/config", ".git/HEAD", ".env", ".env.local", ".env.production",
    ".htaccess", ".htpasswd", ".DS_Store", ".vscode/settings.json",
    "config", "config.php", "config.json", "config.yml", "config.yaml",
    "settings.php", "settings.json", "web.config", "configuration.php",
    "backup", "backup.zip", "backup.sql", "backup.tar.gz", "backups",
    "db_backup.sql", "database.sql", "dump.sql", "site_backup.zip",
    "api", "api/v1", "api/v2", "api-docs", "swagger", "swagger.json",
    "swagger-ui.html", "graphql", "graphiql",
    "test", "test.php", "testing", "dev", "development", "staging",
    "debug", "debug.php", "trace", "actuator", "actuator/health",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "humans.txt",
    "readme.md", "README.md", "changelog.md", "CHANGELOG.md", "license.txt",
    "server-status", "server-info", "info.php", "phpinfo.php",
    ".well-known/security.txt", "security.txt",
    "uploads", "upload", "files", "download", "downloads", "static",
    "assets", "media", "images", "tmp", "temp", "cache", "logs", "log",
    "private", "secret", "secrets", "internal", "hidden",
    "users", "user", "accounts", "account", "profile",
    "api/users", "api/admin", "api/config", "api/health", "api/status",
    "health", "status", "metrics", "version", "about",
    "install", "install.php", "setup", "setup.php", "update.php",
    "composer.json", "package.json", "yarn.lock", "Gemfile",
    "docker-compose.yml", "Dockerfile", ".dockerignore",
    "old", "old_site", "backup_old", "v1", "v2", "beta",
]

INTERESTING_STATUS = {200, 201, 204, 301, 302, 307, 308, 401, 403}


def _get_baseline(base_url, timeout):
    random_path = "".join(random.choices(string.ascii_lowercase, k=20))
    try:
        resp = requests.get(
            f"{base_url}/{random_path}-kesh1fg-probe",
            timeout=timeout, verify=False, allow_redirects=False,
        )
        return resp.status_code, len(resp.content)
    except requests.RequestException:
        return None, None


def _check_path(base_url, path, timeout, baseline_status, baseline_len):
    url = f"{base_url}/{path}"
    try:
        resp = requests.get(
            url, timeout=timeout, verify=False, allow_redirects=False,
        )
    except requests.RequestException:
        return None

    status = resp.status_code
    length = len(resp.content)

    if status not in INTERESTING_STATUS:
        return None

    if baseline_status is not None and status == baseline_status and length == baseline_len:
        return None

    return {
        "path": f"/{path}",
        "status_code": status,
        "content_length": length,
        "url": url,
    }


def run_kesh1fg(target, concurrency=30, timeout=5):
    base_url = target.rstrip("/")
    if not base_url.startswith("http"):
        base_url = f"http://{base_url}"

    start = time.time()
    baseline_status, baseline_len = _get_baseline(base_url, timeout)

    found = []
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [
            executor.submit(_check_path, base_url, p, timeout, baseline_status, baseline_len)
            for p in COMMON_PATHS
        ]
        for future in as_completed(futures):
            sonuc = future.result()
            if sonuc:
                found.append(sonuc)

    found.sort(key=lambda x: x["path"])

    return {
        "target": base_url,
        "tried": len(COMMON_PATHS),
        "found": found,
        "count": len(found),
        "duration_sec": round(time.time() - start, 1),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_kesh1fg("http://127.0.0.1:3000"), indent=2, ensure_ascii=False))
