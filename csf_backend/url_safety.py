"""Validate server-side HTTP destinations before making outbound requests."""
import ipaddress
import socket
from urllib.parse import urlsplit
import urllib.request


def validate_public_http_url(url):
    """Return (True, '') only for HTTP(S) URLs resolving to public addresses."""
    if not isinstance(url, str) or len(url) > 2048:
        return False, "URL is missing or too long"
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return False, "Only HTTP and HTTPS URLs are allowed"
        if parsed.username or parsed.password:
            return False, "URLs containing credentials are not allowed"
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        if not 1 <= port <= 65535:
            return False, "Invalid URL port"
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)}
        if not addresses:
            return False, "URL hostname did not resolve"
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                    or ip.is_reserved or ip.is_unspecified):
                return False, "Private or special network destinations are not allowed"
    except (ValueError, OSError, socket.gaierror):
        return False, "URL hostname could not be validated"
    return True, ""


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def _check(self, newurl):
        ok, error = validate_public_http_url(newurl)
        if not ok:
            raise urllib.error.URLError(error)
        return newurl

    def http_error_301(self, req, fp, code, msg, headers):
        return super().http_error_301(req, fp, code, msg, headers)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._check(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_urlopen(request, timeout=10, context=None):
    """Open a validated HTTP request without following redirects to private hosts."""
    url = request.full_url if hasattr(request, "full_url") else str(request)
    ok, error = validate_public_http_url(url)
    if not ok:
        raise urllib.error.URLError(error)
    handlers = [_SafeRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(request, timeout=timeout)
