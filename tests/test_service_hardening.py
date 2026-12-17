"""Standalone unit tests for SSRF network guard, email hop parsing, and rate limiter."""

from email import message_from_string
import importlib.util
from pathlib import Path
import sys
from flask import Flask
import pytest

SERVICES_DIR = Path(__file__).resolve().parent.parent / "app" / "services"


def _load_service(module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, SERVICES_DIR / f"{module_name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


email_parser = _load_service("email_parser")
network_guard = _load_service("network_guard")
rate_limiter = _load_service("rate_limiter")


def test_network_guard_blocks_ipv4_mapped_ipv6_ssrf_targets():
    # Link-local metadata over IPv4-mapped IPv6 must always be blocked even when allow_private=True
    mapped_meta = network_guard.validate_scan_target("::ffff:169.254.169.254", allow_private=True)
    assert mapped_meta.allowed is False
    assert mapped_meta.restricted is True

    mapped_loopback = network_guard.validate_scan_target("::ffff:127.0.0.1", allow_private=False)
    assert mapped_loopback.allowed is False
    assert mapped_loopback.restricted is True

    mapped_private = network_guard.validate_scan_target("::ffff:10.0.0.1", allow_private=False)
    assert mapped_private.allowed is False
    assert mapped_private.restricted is True

    public_v4 = network_guard.validate_scan_target("93.184.216.34", allow_private=False)
    assert public_v4.allowed is True
    assert public_v4.restricted is False


def test_parse_received_hops_handles_mixed_naive_aware_and_offsets():
    raw_headers = "\n".join([
        "Received: from mx.example.com ([93.184.216.34]) by inbox.local; Wed, 28 Oct 2026 05:30:30 -0500",
        "Received: from relay.example.org ([198.51.100.12]) by mx.example.com; Wed, 28 Oct 2026 10:30:00",
    ])
    msg = message_from_string(raw_headers)
    hops = email_parser.parse_received_hops(msg)

    assert len(hops) == 2
    assert hops[0]["timestamp"] == "2026-10-28 10:30:00 UTC"
    assert hops[1]["timestamp"] == "2026-10-28 10:30:30 UTC"
    assert hops[1]["delay_seconds"] == 30


def test_rate_limiter_validation_and_client_key_normalization():
    limiter = rate_limiter.SlidingWindowRateLimiter()
    with pytest.raises(ValueError, match="limit"):
        limiter.check("ip:1.2.3.4", limit=0, window_seconds=60)
    with pytest.raises(ValueError, match="window_seconds"):
        limiter.check("ip:1.2.3.4", limit=5, window_seconds=0)

    app = Flask(__name__)
    with app.test_request_context("/api/v1/scan-url", headers={"X-API-Key": "  my-key  "}):
        trimmed_key = rate_limiter._client_rate_key()
    with app.test_request_context("/api/v1/scan-url", headers={"X-API-Key": "my-key"}):
        plain_key = rate_limiter._client_rate_key()
    assert trimmed_key == plain_key

    with app.test_request_context("/api/v1/scan-url", headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"}):
        assert rate_limiter._client_rate_key() == "ip:203.0.113.9"
