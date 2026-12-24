"""Standalone regression tests for tunneled SSRF blocking, hash safety, and HIBP prefix checks."""

import hmac
import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch

SERVICES_DIR = Path(__file__).resolve().parent.parent / "app" / "services"


def _load_service(module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, SERVICES_DIR / f"{module_name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


network_guard = _load_service("network_guard")
hash_service = _load_service("hash_service")
password_service = _load_service("password_service")


def test_network_guard_blocks_6to4_teredo_and_control_chars():
    # 2002:a9fe:a9fe:: embeds 169.254.169.254 via 6to4
    res_6to4_meta = network_guard.validate_scan_target("2002:a9fe:a9fe::1", allow_private=True)
    assert res_6to4_meta.allowed is False
    assert res_6to4_meta.restricted is True

    # 2002:7f00:0001:: embeds 127.0.0.1 via 6to4
    res_6to4_loop = network_guard.validate_scan_target("2002:7f00:0001::1", allow_private=False)
    assert res_6to4_loop.allowed is False
    assert res_6to4_loop.restricted is True

    # Teredo prefix 2001:0000:: embedding link-local server 169.254.169.254
    res_teredo = network_guard.validate_scan_target("2001:0000:a9fe:a9fe::1", allow_private=True)
    assert res_teredo.allowed is False
    assert res_teredo.restricted is True

    res_ctrl = network_guard.validate_scan_target("example.com\r\n", allow_private=True)
    assert res_ctrl.allowed is False
    assert res_ctrl.restricted is True


def test_hash_service_uses_compare_digest_and_handles_empty_input():
    assert hash_service.identify_hash("")[0]["algorithm"] == "Empty Input"
    assert hash_service.identify_hash(None)[0]["algorithm"] == "Empty Input"

    payload = b"integrity-check"
    expected = hash_service.generate_hashes(payload)["sha256"]
    with patch.object(hmac, "compare_digest", wraps=hmac.compare_digest) as spy:
        res = hash_service.verify_file_checksum(payload, expected)
        assert res["match"] is True
        assert spy.called

    miss = hash_service.verify_file_checksum(payload, None)
    assert miss["match"] is False
    assert miss["algorithm"] == "Empty Input"


def test_query_hibp_range_rejects_trailing_newline_and_non_strings():
    ok_nl, msg_nl = password_service.query_hibp_range("5BAA6\n")
    assert ok_nl is False
    assert "Invalid prefix" in msg_nl

    ok_none, msg_none = password_service.query_hibp_range(None)
    assert ok_none is False
    assert "Invalid prefix" in msg_none

    ok_ws, msg_ws = password_service.query_hibp_range(" 5BAA6 ")
    assert ok_ws is False
    assert "Invalid prefix" in msg_ws
