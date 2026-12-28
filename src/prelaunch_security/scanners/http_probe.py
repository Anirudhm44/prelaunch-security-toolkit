"""Live HTTP probes for localhost/own-staging targets (Checks 04, 12, 13, 14, 15, 16, 20, 23).

CORS (13), CSRF (16) and login rate-limit (12) probes never assume application
routes. Configure them via routes={"cors": ..., "csrf": ..., "login": ...} (CLI:
--cors-path / --csrf-path / --login-path) or the matching PRELAUNCH_PROBE_*_PATH
environment variables. Unconfigured routes or routes returning 404 are MANUAL
(NOT RUN), never PASSED or FAIL. Every request and every redirect hop is checked
against is_allowed_host() BEFORE a request is sent.
"""
from __future__ import annotations

import json
import os
from urllib import error, parse, request
from typing import Any

from ..catalog import load_catalog
from . import finding

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap for non-destructive probes
MAX_REDIRECTS = 5
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
REQUIRED_HEADERS = {
    "Content-Security-Policy": "14",
    "Strict-Transport-Security": "04",
    "X-Content-Type-Options": "14",
    "X-Frame-Options": "14",
    "Referrer-Policy": "14",
    "Permissions-Policy": "14",
    "Cross-Origin-Opener-Policy": "14",
}


class RefusedProbeError(PermissionError):
    """Raised before any request is sent to a non-allowlisted URL or redirect hop."""


class _NoRedirectHandler(request.HTTPRedirectHandler):
    """Disable urllib's automatic redirects so every hop is validated first."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802 (urllib API)
        return None


def is_allowed_host(url: str) -> bool:
    try:
        parsed = parse.urlparse(url)
        if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
            return False
        _ = parsed.port  # raises ValueError on malformed port
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    if host in LOCAL_HOSTS:
        return True
    extra = {h.strip().lower() for h in os.environ.get("PRELAUNCH_ALLOWED_PROBE_HOSTS", "").split(",") if h.strip()}
    return host in extra


def _require_allowed(url: str) -> None:
    if not is_allowed_host(url):
        raise RefusedProbeError(
            f"Refusing to probe {url}: target is not allowlisted "
            "(localhost/127.0.0.1/::1 or PRELAUNCH_ALLOWED_PROBE_HOSTS only)"
        )


def _request(url: str, *, method: str = "GET", data: bytes | None = None,
             headers: dict[str, str] | None = None, timeout: float = 4.0):
    """Single request per hop; redirects are followed manually only to allowlisted hosts."""
    opener = request.build_opener(request.ProxyHandler({}), _NoRedirectHandler())
    current_url = url
    current_method = method
    current_data = data
    for _ in range(MAX_REDIRECTS + 1):
        _require_allowed(current_url)
        req = request.Request(current_url, data=current_data, method=current_method, headers=headers or {})
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                resp_headers = dict(resp.headers)
                body = resp.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except error.HTTPError as exc:
            with exc:
                status = exc.code
                resp_headers = dict(exc.headers)
                body = exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except (OSError, ValueError) as exc:
            return 0, {}, str(exc).encode("utf-8", errors="replace")
        location = next((v for k, v in resp_headers.items() if k.lower() == "location"), "")
        if status in REDIRECT_CODES and location and location.strip():
            next_url = parse.urljoin(current_url, location.strip())
            _require_allowed(next_url)  # validate BEFORE requesting next hop
            if status == 303 or (status in (301, 302) and current_method not in ("GET", "HEAD")):
                current_method = "GET"
                current_data = None
            current_url = next_url
            continue
        return status, resp_headers, body
    raise RefusedProbeError(f"Refusing to probe {url}: exceeded {MAX_REDIRECTS} redirect hops")


def _normalise_route(value: str | None, label: str) -> str | None:
    if not value:
        return None
    if not value.startswith("/") or value.startswith("//"):
        raise ValueError(f"{label} route must be a path starting with a single '/': {value!r}")
    return value


def run(base_url: str, *, probe_login_rate_limit: bool = True,
        routes: dict[str, str | None] | None = None) -> list[dict[str, Any]]:
    base_url = base_url.rstrip("/")
    if not is_allowed_host(base_url):
        return [finding("04", "HIGH", "MANUAL",
                        f"Refusing to probe {parse.urlparse(base_url).hostname}: only localhost/127.0.0.1 or PRELAUNCH_ALLOWED_PROBE_HOSTS (own staging) allowed",
                        "Run against localhost/staging, or add your own staging host to PRELAUNCH_ALLOWED_PROBE_HOSTS.")]
    if routes is None:
        routes = {
            "cors": os.environ.get("PRELAUNCH_PROBE_CORS_PATH"),
            "csrf": os.environ.get("PRELAUNCH_PROBE_CSRF_PATH"),
            "login": os.environ.get("PRELAUNCH_PROBE_LOGIN_PATH"),
        }
    cors_route = _normalise_route(routes.get("cors"), "CORS")
    csrf_route = _normalise_route(routes.get("csrf"), "CSRF")
    login_route = _normalise_route(routes.get("login"), "Login")

    try:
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
        if not cors_route:
            out.append(finding("13", "MEDIUM", "MANUAL", "NOT RUN: CORS probe route not configured",
                               "Pass --cors-path (or PRELAUNCH_PROBE_CORS_PATH) for an existing API route on your app (Check 13)."))
        else:
            code, evil_headers, _ = _request(base_url + cors_route, headers={"Origin": "https://evil.example"})
            if code in (0, 404):
                out.append(finding("13", "MEDIUM", "MANUAL",
                                   f"NOT RUN: CORS probe route {cors_route} returned {code or 'unreachable'}",
                                   "Configure an existing route via --cors-path (Check 13)."))
            else:
                acao = next((v for k, v in evil_headers.items() if k.lower() == "access-control-allow-origin"), None)
                out.append(finding("13", "MEDIUM", "FAIL" if acao else "PASSED",
                                   f"Unknown origin received Access-Control-Allow-Origin: {acao} on {cors_route}" if acao
                                   else f"Unknown origin received no Access-Control-Allow-Origin on {cors_route}",
                                   "Use an exact-origin allowlist (Check 13)."))
                ok_code, ok_headers, _ = _request(base_url + cors_route, headers={"Origin": origin})
                if ok_code not in (0, 404):
                    ok_acao = next((v for k, v in ok_headers.items() if k.lower() == "access-control-allow-origin"), None)
                    if ok_acao == origin:
                        out.append(finding("13", "MEDIUM", "PASSED", f"Allowed exact origin received matching CORS header on {cors_route}"))

        # CSRF negative probe: state-changing request with foreign Origin and no token.
        if not csrf_route:
            out.append(finding("16", "HIGH", "MANUAL", "NOT RUN: CSRF probe route not configured",
                               "Pass --csrf-path (or PRELAUNCH_PROBE_CSRF_PATH) for a state-changing POST route on your app (Check 16)."))
        else:
            csrf_status, _, _ = _request(
                base_url + csrf_route, method="POST", data=b'{"name":"csrf-probe"}',
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            )
            if csrf_status in (0, 404):
                out.append(finding("16", "HIGH", "MANUAL",
                                   f"NOT RUN: CSRF probe route {csrf_route} returned {csrf_status or 'unreachable'}",
                                   "Configure an existing POST route via --csrf-path (Check 16)."))
            else:
                out.append(finding("16", "HIGH", "PASSED" if csrf_status in (401, 403) else "FAIL",
                                   f"Foreign-Origin POST {csrf_route} returned {csrf_status}",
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
            if not login_route:
                out.append(finding("12", "HIGH", "MANUAL", "NOT RUN: login rate-limit probe route not configured",
                                   "Pass --login-path (or PRELAUNCH_PROBE_LOGIN_PATH) for your login endpoint (Check 12)."))
            else:
                hit_429 = False
                unavailable: int | None = None
                for _ in range(8):
                    code, _, _ = _request(
                        base_url + login_route, method="POST",
                        data=json.dumps({"email": "nobody@example.invalid", "password": "wrong-password"}).encode(),
                        headers={"Content-Type": "application/json"},
                    )
                    if code in (0, 404):
                        unavailable = code
                        break
                    if code == 429:
                        hit_429 = True
                        break
                if unavailable is not None:
                    out.append(finding("12", "HIGH", "MANUAL",
                                       f"NOT RUN: login rate-limit probe route {login_route} returned {unavailable or 'unreachable'}",
                                       "Configure an existing login POST route via --login-path (Check 12)."))
                else:
                    out.append(finding("12", "HIGH", "PASSED" if hit_429 else "FAIL",
                                       f"Login rate limit on {login_route} returned 429" if hit_429
                                       else f"Login on {login_route} did not return 429 after 8 rapid attempts",
                                       "Implement shared-store rate limiting with 429 + Retry-After (Check 12)."))
        return out
    except RefusedProbeError as exc:
        return [finding("04", "HIGH", "MANUAL", str(exc),
                        "Probe only localhost/127.0.0.1/::1 or hosts in PRELAUNCH_ALLOWED_PROBE_HOSTS; check redirect targets.")]
