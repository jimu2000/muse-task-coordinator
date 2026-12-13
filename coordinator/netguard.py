"""Outbound URL guard: bearer tokens and task data must not travel in
plaintext or be redirected to another host.

HTTPS is required except for loopback (local hub / local webhook).
Redirects are refused outright: urllib would otherwise resend the
Authorization header to the redirect target.
"""
import urllib.parse, urllib.request

LOOPBACK = {"localhost", "127.0.0.1", "::1"}

def check_url(url, allow_http=False):
    """Raise ValueError unless url is https (or loopback http)."""
    p = urllib.parse.urlparse(url or "")
    if p.scheme == "https" and p.hostname:
        return url
    if p.scheme == "http" and p.hostname and \
            (allow_http or p.hostname in LOOPBACK):
        return url
    raise ValueError(
        f"refusing plaintext/non-https URL {url!r}: use https:// "
        "(http is only allowed for loopback, or with an explicit opt-in)")

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"refusing redirect to {newurl!r}")

_OPENER = urllib.request.build_opener(_NoRedirect)

def urlopen(req, timeout=30):
    return _OPENER.open(req, timeout=timeout)

import ipaddress

_INTERNAL_SUFFIXES = (".local", ".internal", ".intranet", ".lan",
                      ".home", ".corp")
_METADATA_HOSTS = {"metadata.google.internal", "metadata.google",
                   "instance-data"}

def _host_allowed(host, allowed_hosts):
    host = (host or "").lower().rstrip(".")
    for entry in allowed_hosts or ():
        e = str(entry).strip().lower().rstrip(".")
        if not e:
            continue
        if e.startswith("*."):
            if host.endswith(e[1:]) and host != e[2:]:
                return True
        elif host == e:
            return True
    return False

def check_webhook_url(url, allowed_hosts=()):
    """HTTPS + SSRF guard for the operator-configured notify webhook.

    Beyond check_url: userinfo is refused (credentials in URL),
    private/reserved/loopback/link-local IP literals and internal
    hostnames (incl. cloud metadata names) are blocked, and when
    NOTIFY_WEBHOOK_ALLOWED_HOSTS is configured the host must match
    it (exact or *.suffix). Loopback http stays allowed only for
    local dev and only when no allowlist is set / it matches.
    DNS names that resolve privately cannot be fully pinned here
    (TOCTOU); the allowlist is the strong control -- set it in prod.
    """
    check_url(url)
    p = urllib.parse.urlparse(url or "")
    host = (p.hostname or "").lower().rstrip(".")
    if p.username or p.password:
        raise ValueError("refusing webhook URL with embedded credentials")
    allow = [a for a in (allowed_hosts or ()) if str(a).strip()]
    if allow and not _host_allowed(host, allow):
        raise ValueError(f"webhook host {host!r} not in allowlist")
    if host in LOOPBACK:
        if p.scheme == "http" and not allow:
            return url
        if allow and _host_allowed(host, allow):
            return url
        raise ValueError("refusing loopback webhook host")
    if host in _METADATA_HOSTS or host.endswith(_INTERNAL_SUFFIXES) \
            or "." not in host:
        raise ValueError(f"refusing internal webhook host {host!r}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return url
    if not ip.is_global:
        raise ValueError(f"refusing non-public webhook IP {host!r}")
    return url
