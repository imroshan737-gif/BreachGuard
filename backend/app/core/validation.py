import ipaddress
import os
import socket
from urllib.parse import urlparse


class TargetError(ValueError):
    pass


def _is_blocked(ip) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local      # includes 169.254.169.254 (cloud metadata)
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_target(url: str) -> str:
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise TargetError("Only http/https URLs are allowed")
    if not parsed.hostname:
        raise TargetError("URL has no hostname")

    # Set BREACHGUARD_ALLOW_LOCAL=1 only on your machine, to scan local Juice Shop
    allow_local = os.getenv("BREACHGUARD_ALLOW_LOCAL", "0") == "1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    try:
        infos = socket.getaddrinfo(parsed.hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise TargetError("Could not resolve hostname")

    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if _is_blocked(ip) and not allow_local:
            raise TargetError(f"Blocked: {parsed.hostname} resolves to a private/internal address")

    return url