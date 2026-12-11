import pytest

from app import create_app, db
from app.config import Config, TestConfig
from app.services.port_scanner_service import audit_host_ports
from app.services.ssl_headers_service import analyze_headers_and_ssl


def test_production_requires_non_default_secret_key(monkeypatch):
    class ProdDefaultSecret(Config):
        TESTING = False
        SECRET_KEY = Config.DEFAULT_DEV_SECRET_KEY
        SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

    monkeypatch.setenv('FLASK_ENV', 'production')
    with pytest.raises(RuntimeError, match='SECRET_KEY'):
        create_app(ProdDefaultSecret)

    class ProdCustomSecret(Config):
        TESTING = False
        SECRET_KEY = 'a-strong-unique-production-secret-key'
        SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

    prod_app = create_app(ProdCustomSecret)
    assert prod_app.config['SECRET_KEY'] == 'a-strong-unique-production-secret-key'


def test_api_rate_limiter_enforces_429_and_separates_api_keys():
    class TightLimitConfig(TestConfig):
        API_RATE_LIMIT_PER_MIN = 2
        API_RATE_LIMIT_WINDOW_SECONDS = 60

    limited_app = create_app(TightLimitConfig)
    with limited_app.app_context():
        db.create_all()
        client = limited_app.test_client()

        r1 = client.post('/api/v1/scan-url', json={'url': 'https://example.org'})
        r2 = client.post('/api/v1/scan-url', json={'url': 'https://example.org'})
        r3 = client.post('/api/v1/scan-url', json={'url': 'https://example.org'})

        assert r1.status_code == 200
        assert r1.headers['X-RateLimit-Limit'] == '2'
        assert r1.headers['X-RateLimit-Remaining'] == '1'
        assert r2.status_code == 200
        assert r2.headers['X-RateLimit-Remaining'] == '0'
        assert r3.status_code == 429
        assert 'Retry-After' in r3.headers
        assert r3.get_json()['status'] == 'error'

        # Separate API key bucket should remain independent of IP bucket
        r_key = client.post(
            '/api/v1/scan-url',
            headers={'X-API-Key': 'independent-caller-key'},
            json={'url': 'https://example.org'},
        )
        assert r_key.status_code == 200
        db.session.remove()
        db.drop_all()


def test_private_network_scans_gated_when_disabled():
    class ProdScanPolicyConfig(TestConfig):
        ALLOW_PRIVATE_NETWORK_SCANS = False

    restricted_app = create_app(ProdScanPolicyConfig)
    with restricted_app.app_context():
        db.create_all()
        client = restricted_app.test_client()

        for private_target in ['127.0.0.1', '10.0.0.5', '192.168.1.10', '169.254.169.254']:
            port_res = client.post('/api/v1/scan-ports', json={'host': private_target})
            assert port_res.status_code == 403
            assert port_res.get_json()['data']['restricted'] is True

            ssl_res = client.post('/api/v1/scan-ssl-headers', json={'target': f'http://{private_target}'})
            assert ssl_res.status_code == 403
            assert ssl_res.get_json()['data']['restricted'] is True

        db.session.remove()
        db.drop_all()


def test_network_guard_direct_service_calls():
    # Direct service default allows loopback for local audits while always blocking link-local metadata
    local_ports = audit_host_ports('127.0.0.1', allow_private=True)
    assert local_ports['restricted'] is False
    assert local_ports['ip'] == '127.0.0.1'

    blocked_meta_ports = audit_host_ports('169.254.169.254', allow_private=True)
    assert blocked_meta_ports['restricted'] is True
    assert blocked_meta_ports['ip'] is None

    blocked_private_ssl = analyze_headers_and_ssl('https://10.0.0.1', allow_private=False)
    assert blocked_private_ssl['restricted'] is True
    assert blocked_private_ssl['score'] == 0
