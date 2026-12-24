"""Owner-authorized Funnel may require time to issue its first certificate."""
import contextlib
import io
import json
import ssl
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from scripts import guided_setup, setup_oauth


ORIGIN = "https://mac.example.ts.net"
VALID = {"issuer": ORIGIN+"/", "authorization_endpoint": ORIGIN+"/authorize",
         "token_endpoint": ORIGIN+"/token"}


class Response:
    def __init__(self, status, payload=None, challenge=False):
        self.status = status
        self.payload = payload
        self.headers = {"WWW-Authenticate": "Bearer"} if challenge else {}
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
    def read(self, size):
        return json.dumps(self.payload).encode()[:size]


def http_error(status, challenge=False):
    return urllib.error.HTTPError(ORIGIN, status, "not displayed",
                                 {"WWW-Authenticate": "Bearer"} if challenge else {}, io.BytesIO())


def transport():
    return urllib.error.URLError(TimeoutError("private diagnostic marker"))


def probe(metadata, anonymous):
    opener = mock.Mock()
    opener.open.side_effect = [metadata, anonymous]
    with mock.patch.object(setup_oauth.urllib.request, "build_opener", return_value=opener):
        result = setup_oauth.probe(ORIGIN)
    assert opener.open.call_count == 2
    assert "private diagnostic marker" not in repr(result)
    return result


@pytest.mark.parametrize("metadata,anonymous", [
    (transport(), transport()),
    (http_error(503), http_error(502)),
    (Response(200, VALID), transport()),
    (transport(), http_error(401, True)),
])
def test_initial_temporary_transport_or_gateway_failure_can_retry(metadata, anonymous):
    result = probe(metadata, anonymous)
    assert result["status"] == "public_oauth_preflight_failed"
    assert result["retryable"] is True
    assert result["external_connectivity_verified"] is False


@pytest.mark.parametrize("metadata,anonymous", [
    (Response(200, {**VALID, "issuer": "https://wrong.example"}), transport()),
    (Response(200, {**VALID, "token_endpoint": "https://wrong.example/token"}), http_error(401, True)),
    (urllib.error.URLError(ssl.SSLCertVerificationError("private diagnostic marker")), transport()),
    (http_error(302), transport()),
    (transport(), Response(200, {})),
    (Response(200, VALID), http_error(401, False)),
    (Response(200, VALID), http_error(403)),
    (http_error(404), http_error(401, True)),
])
def test_security_or_permanent_failure_never_retries(metadata, anonymous):
    result = probe(metadata, anonymous)
    assert result["status"] == "public_oauth_preflight_failed"
    assert result["retryable"] is False


def test_exact_https_success_is_not_external_or_authenticated_acceptance():
    result = probe(Response(200, VALID), http_error(401, True))
    assert result["status"] == "public_oauth_preflight_pass"
    assert result["oauth_metadata_valid"] and result["anonymous_auth_challenge"]
    assert result["metadata_http_status"] == 200 and result["anonymous_mcp_http_status"] == 401
    assert result["retryable"] is False
    assert result["probe_scope"] == "installer_host"
    assert result["oauth_login_verified"] is False
    assert result["external_connectivity_verified"] is False


class Clock:
    def __init__(self):
        self.elapsed = 0.0
        self.delays = []
    def __call__(self):
        return self.elapsed
    def sleep(self, seconds):
        self.elapsed += seconds
        self.delays.append(seconds)


TRANSIENT = {"status": "public_oauth_preflight_failed", "retryable": True}
PERMANENT = {"status": "public_oauth_preflight_failed", "retryable": False}
PASS = {"status": "public_oauth_preflight_pass", "retryable": False}


def test_readiness_wait_succeeds_after_40_seconds_without_republishing():
    clk = Clock()
    calls = []
    def attempt(url, **kwargs):
        assert url == ORIGIN
        calls.append(kwargs)
        return PASS if clk.elapsed >= 38 else TRANSIENT
    result = setup_oauth.wait_for_funnel_https(
        ORIGIN, probe_fn=attempt, clock=clk, sleep=clk.sleep)
    assert result["status"] == "public_oauth_preflight_pass"
    assert result["attempts"] == 5
    assert clk.delays == [5, 10, 15, 20]
    assert len(calls) == 5
    assert not result["retry_exhausted"]


def test_permanent_failure_stops_even_after_one_transient():
    clk = Clock()
    attempt = mock.Mock(side_effect=[TRANSIENT, PERMANENT])
    result = setup_oauth.wait_for_funnel_https(
        ORIGIN, probe_fn=attempt, clock=clk, sleep=clk.sleep)
    assert result["status"] == "public_oauth_preflight_failed"
    assert result["attempts"] == 2
    assert clk.delays == [5]
    assert not result["retry_exhausted"]


def test_repeated_temporary_failure_has_finite_attempts_and_budget():
    clk = Clock()
    def attempt(url, **kwargs):
        clk.elapsed += min(12, kwargs.get("timeout", 12)) * 2
        return TRANSIENT
    result = setup_oauth.wait_for_funnel_https(
        ORIGIN, probe_fn=attempt, clock=clk, sleep=clk.sleep)
    assert result["status"] == "public_oauth_preflight_failed"
    assert 1 < result["attempts"] <= 6
    assert clk.elapsed <= 90
    assert result["retry_exhausted"]


def test_guided_setup_retries_probe_only_preserving_oauth_and_funnel():
    events = []
    clk = Clock()
    def retry(origin, **kwargs):
        return setup_oauth.wait_for_funnel_https(
            origin, clock=clk, sleep=clk.sleep, **kwargs)
    with mock.patch.object(guided_setup, "gui_permissions", return_value=True), \
         mock.patch.object(guided_setup, "guided_network", return_value={
             "status": "ready_for_oauth", "route": "tailscale_funnel", "public_url": ORIGIN}), \
         mock.patch.object(guided_setup, "oauth_check", return_value={"provider":"local",
                   "public_url": ORIGIN,"client_registration":"cimd"}), \
         mock.patch.object(guided_setup, "local_oauth_configure") as configure, \
         mock.patch.object(guided_setup, "ensure_remote_service", side_effect=lambda *a:events.append("service")), \
         mock.patch.object(guided_setup, "verify_local_oauth", side_effect=lambda *a, **k:events.append("guard")), \
         mock.patch.object(guided_setup, "enable_funnel", side_effect=lambda *a, **k:events.append("funnel")) as funnel, \
         mock.patch.object(guided_setup, "oauth_probe", side_effect=[TRANSIENT, TRANSIENT, PASS]) as probes, \
         mock.patch.object(guided_setup, "wait_for_funnel_https", side_effect=retry), \
         contextlib.redirect_stdout(io.StringIO()) as output:
        result = guided_setup._setup_locked(Path("/synthetic"), input_fn=lambda _: pytest.fail("unexpected prompt"),
                                            language="en")
    assert result["status"] == "pending_chatgpt_connection"
    assert result["chatgpt_oauth_verified"] is False
    configure.assert_not_called()
    funnel.assert_called_once()
    assert events == ["service", "guard", "funnel"]
    assert probes.call_count == 3
    assert "outside the tailnet" in output.getvalue()
