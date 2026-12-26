"""Live HTTP probes for localhost/own-staging targets (Checks 04, 12, 13, 14, 15, 16, 20, 23)."""
from __future__ import annotations

import json
import os
from urllib import error, parse, request
from typing import Any

from ..catalog import load_catalog
from . import finding

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap for non-destructive probes
REQUIRED_HEADERS = {
    "Content-Security-Policy": "14",
    "Strict-Transport-Security": "04",
    "X-Content-Type-Options": "14",
    "X-Frame-Options": "14",
    "Referrer-Policy": "14",
    "Permissions-Policy": "14",
    "Cross-Origin-Opener-Policy": "14",
}


def is_allowed_host(url: str) -> bool:
    parsed = parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    if host in LOCAL_HOSTS:
        return True
    extra = {h.strip().lower() for h in os.environ.get("PRELAUNCH_ALLOWED_PROBE_HOSTS", "").split(",") if h.strip()}
    return host in extra


def _request(url: str, *, method: str = "GET", data: bytes | None = None,
             headers: dict[str, str] | None = None, timeout: float = 4.0):
    req = request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
    except error.HTTPError as exc:
        with exc:
            return exc.code, dict(exc.headers), exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
    except (OSError, ValueError) as exc:
        return 0, {}, str(exc).encode("utf-8", errors="replace")


def run(base_url: str, *, probe_login_rate_limit: bool = True) -> list[dict[str, Any]]:
    base_url = base_url.rstrip("/")
    if not is_allowed_host(base_url):
        return [finding("04", "HIGH", "MANUAL",
                        f"Refusing to probe {parse.urlparse(base_url).hostname}: only localhost/127.0.0.1 or PRELAUNCH_ALLOWED_PROBE_HOSTS (own staging) allowed",
                        "Run against localhost/staging, or add your own staging host to PRELAUNCH_ALLOWED_PROBE_HOSTS.")]
    out: list[dict[str, Any]] = []
    status, headers, _ = _request(base_url + "/")
    if status == 0:
        return [finding("04", "HIGH", "MANUAL", f"Target unreachable: {base_url}", "Start the app and re-run the audit.")]
    present = {k for k in REQUIRED_HEADERS if any(h.lower() == k.lower() for h in headers)}
    missing = sorted(set(REQUIRED_HEADERS) - present)
    for name in missing:
        cid = REQUIRED_HEADERS[name]
        if name == "Strict-Transport-Security" and parse.urlparse(base_url).scheme == "http":
            out.append(finding(cid, "HIGH" if cid == "04" else "MEDIUM", "MANUAL",
                               "HSTS not observed over local HTTP (production HTTPS/HSTS is a host-level manual action)",
                               "Configure HTTPS redirect + HSTS at the host (Check 04) and verify on the live domain."))
        else:
            out.append(finding(cid, "HIGH" if cid == "04" else "MEDIUM", "FAIL", f"Missing header: {name}",
                               f"Add {name} to all responses (Check {cid})."))
    for name in present:
        out.append(finding(REQUIRED_HEADERS[name], "HIGH" if REQUIRED_HEADERS[name] == "04" else "MEDIUM", "PASSED", f"Header present: {name}"))
    powered = next((v for k, v in headers.items() if k.lower() == "x-powered-by"), None)
    out.append(finding("20", "HIGH", "FAIL" if powered else "PASSED",
                       f"X-Powered-By exposed: {powered}" if powered else "X-Powered-By absent"))

    origin = f"{parse.urlparse(base_url).scheme}://{parse.urlparse(base_url).netloc}"
    _, evil_headers, _ = _request(base_url + "/api/me", headers={"Origin": "https://evil.example"})
    acao = next((v for k, v in evil_headers.items() if k.lower() == "access-control-allow-origin"), None)
    out.append(finding("13", "MEDIUM", "FAIL" if acao else "PASSED",
                       f"Unknown origin received Access-Control-Allow-Origin: {acao}" if acao else "Unknown origin received no Access-Control-Allow-Origin",
                       "Use an exact-origin allowlist (Check 13)."))
    _, ok_headers, _ = _request(base_url + "/api/products", headers={"Origin": origin})
    ok_acao = next((v for k, v in ok_headers.items() if k.lower() == "access-control-allow-origin"), None)
    if ok_acao == origin:
        out.append(finding("13", "MEDIUM", "PASSED", "Allowed exact origin received matching CORS header"))

    # CSRF negative probe: state-changing request with foreign Origin and no token.
    csrf_status, _, _ = _request(
        base_url + "/api/plants", method="POST", data=b'{"name":"csrf","species":"test"}',
        headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
    )
    out.append(finding("16", "HIGH", "PASSED" if csrf_status in (401, 403) else "FAIL",
                       f"Foreign-Origin POST /api/plants returned {csrf_status}",
                       "Reject state-changing requests with foreign Origin / missing CSRF token (Check 16)."))

    # Exposed paths.
    bad_paths = []
    for path in load_catalog()["exposed_paths"]:
        code, _, _ = _request(base_url + path)
        if code == 200:
            bad_paths.append(path)
    out.append(finding("23", "CRITICAL", "FAIL" if bad_paths else "PASSED",
                       "Exposed paths returned 200: " + ", ".join(bad_paths) if bad_paths
                       else f"All {len(load_catalog()['exposed_paths'])} sensitive paths returned non-200",
                       "Deny dotfiles/dumps and rotate any secrets in exposed files (Checks 23, 25)."))

    # Error leakage.
    _, _, err_body = _request(base_url + "/definitely-not-a-real-route")
    leak = any(tok in err_body.lower() for tok in (b"traceback", b"sqlite", b"select ", b"/users/", b"/home/"))
    out.append(finding("20", "HIGH", "FAIL" if leak else "PASSED",
                       "404 response appears to leak internals" if leak else "404 response contains no stack trace or SQL",
                       "Return generic errors with a request ID (Check 20)."))

    if probe_login_rate_limit:
        hit_429 = False
        for _ in range(8):
            code, _, _ = _request(
                base_url + "/api/auth/login", method="POST",
                data=json.dumps({"email": "nobody@example.invalid", "password": "wrong-password"}).encode(),
                headers={"Content-Type": "application/json"},
            )
            if code == 429:
                hit_429 = True
                break
        out.append(finding("12", "HIGH", "PASSED" if hit_429 else "FAIL",
                           "Login rate limit returned 429" if hit_429 else "Login did not return 429 after 8 rapid attempts",
                           "Implement shared-store rate limiting with 429 + Retry-After (Check 12)."))
    return out
