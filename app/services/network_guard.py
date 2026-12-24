"""Shared SSRF and network target validation helpers for active scanner services."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
from typing import Optional


@dataclass(frozen=True)
class TargetValidationResult:
    allowed: bool
    ip: Optional[str]
    reason: Optional[str]
    restricted: bool


def _iter_embedded_ips(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Extract the IP itself plus any embedded IPv4 addresses (mapped, 6to4, Teredo)."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            server, client = ip_obj.teredo
            candidates.extend([server, client])
    return candidates


def _classify_disallowed_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool
) -> Optional[str]:
    for candidate in _iter_embedded_ips(ip_obj):
        if candidate.is_link_local or candidate.is_multicast or candidate.is_unspecified:
            return "Link-local, multicast, and unspecified targets are restricted."
        if not allow_private and (candidate.is_private or candidate.is_loopback or candidate.is_reserved):
            return "Scanning RFC 1918 private, loopback, or reserved targets is disabled in this environment."
    return None


def validate_scan_target(
    hostname: str, *, allow_private: bool = True
) -> TargetValidationResult:
    """Resolve hostname/IP and enforce link-local, tunneled-IPv4, and optional private-network restrictions."""
    if not isinstance(hostname, str):
        return TargetValidationResult(False, None, "Invalid or empty target host.", False)
    if any(ch in hostname for ch in ("\x00", "\r", "\n")):
        return TargetValidationResult(False, None, "Target host contains invalid control characters.", True)

    cleaned = hostname.strip().strip("[]")
    if not cleaned:
        return TargetValidationResult(False, None, "Invalid or empty target host.", False)

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        reason = _classify_disallowed_ip(ip_obj, allow_private=allow_private)
        if reason:
            return TargetValidationResult(False, str(ip_obj), reason, True)
        return TargetValidationResult(True, str(ip_obj), None, False)
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        return TargetValidationResult(False, None, f"DNS resolution failed for {cleaned}: {exc}", False)

    resolved_ips = []
    for item in addr_info:
        addr = item[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        reason = _classify_disallowed_ip(ip_obj, allow_private=allow_private)
        if reason:
            return TargetValidationResult(False, str(ip_obj), reason, True)
        resolved_ips.append(str(ip_obj))

    if not resolved_ips:
        return TargetValidationResult(False, None, f"No valid IP address resolved for {cleaned}.", False)
    return TargetValidationResult(True, resolved_ips[0], None, False)
