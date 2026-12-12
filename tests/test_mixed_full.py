"""Regression tests for the complete processing path. No network by default."""

import json
import os
import subprocess
import sys

import pytest

from _pii_sanitizer import detect, local
from pii_sanitizer import (
    PIISanitizer,
    SanitizationError,
    sanitize_file,
    sanitize_text,
    send_redacted,
)

RAW = "Ada Example <ada@example.org>"
EMPTY = '{"entities":[]}'


def evidence(*pairs):
    return json.dumps(
        {"entities": [{"type": kind, "original_value": value} for kind, value in pairs]}
    )


@pytest.fixture
def model(monkeypatch):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    responses = []
    calls = []

    def post(path, body):
        calls.append((path, body))
        if path == "/api/show":
            return {"model_info": {"general.architecture": "gemma4"}}
        response = responses.pop(0)
        if isinstance(response, Exception):
            raise response
        if isinstance(response, dict):
            return response
        return {"message": {"content": response}, "done": True, "done_reason": "stop"}

    monkeypatch.setattr(local, "_post", post)
    return responses, calls


@pytest.mark.parametrize(
    "bad",
    [
        TimeoutError(RAW),
        OSError(RAW),
        "",
        "not-json",
        "[]",
        "null",
        "{}",
        "   ",
        '{"entities":null}',
        '{"entities":[],"entities":[]}',
        '{"entities":[null]}',
        '{"redacted_text":"[NAME]"}',
        '{"entities":[],"extra":"raw"}',
        '{"entities":[{"type":"NAME"}]}',
        evidence(("NAME", "Absent")),
        evidence(("NAME", "")),
        evidence(("NAME", 42)),
        evidence(("Ada Example", "Ada")),
        evidence(("PHONE", "+12025550100")),
        {"done": True, "done_reason": "length", "message": {"content": EMPTY}},
        {"done": False, "done_reason": "stop", "message": {"content": EMPTY}},
    ],
)
def test_exhausted_pass_blocks_files_and_egress(bad, model, tmp_path):
    source, target = tmp_path / "in", tmp_path / "out"
    source.write_text(RAW)
    target.write_text("previously verified")
    responses, _ = model
    responses.extend([bad, bad, bad])
    with pytest.raises(SanitizationError) as err:
        sanitize_file(source, target, max_retries=0)
    assert RAW not in str(err.value)
    assert target.read_text() == "previously verified"
    assert set(tmp_path.iterdir()) == {source, target}
    released = []
    with pytest.raises(SanitizationError):
        send_redacted(RAW, released.append, max_retries=0)
    assert not released


def test_no_service_does_not_pass_as_clean(monkeypatch, tmp_path):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def offline(*args, **kwargs):
        raise ConnectionRefusedError(RAW)

    monkeypatch.setattr(local, "_post", offline)
    src, dst = tmp_path / "in", tmp_path / "out"
    src.write_text("The kernel stopped")
    with pytest.raises(SanitizationError, match="unavailable"):
        sanitize_file(src, dst)
    assert not dst.exists()


def test_only_verified_empty_response_can_be_clean(model):
    model[0].extend([EMPTY] * 3)
    result = sanitize_text("The kernel stopped")
    assert result["status"] == "ok" and result["passes_completed"] == 3
    assert result["redacted_text"] == "The kernel stopped"
    assert result["entities_found"] == []


def test_critical_pass_failure_after_partial_detection(model):
    model[0].extend([evidence(("NAME", "Ada Example")), TimeoutError()])
    with pytest.raises(SanitizationError):
        sanitize_text(RAW, max_retries=0)


def test_hybrid_union_retry_and_public_contract(model):
    responses, calls = model
    responses.extend(
        [
            "broken",
            evidence(("NAME", "Ada Example")),
            evidence(("COMPANY", "Example")),
            evidence(("PROJECT", "Delta")),
            EMPTY,
        ]
    )
    progress = []
    text = RAW + " joined Delta"
    result = sanitize_text(text, progress=progress.append)
    assert result["redacted_text"] == "[NAME_001] <[EMAIL_001]> joined [PROJECT_001]"
    assert result["passes_completed"] == 3
    assert len(progress) == 5
    assert len({item[1]["messages"][0]["content"] for item in calls[1:]}) == 3
    for secret in ["Ada", "ada@", "Delta", "original_value"]:
        assert secret not in json.dumps(result) + str(progress)
    assert result["stats"]["total_entities"] == 3
    assert calls[0] == ("/api/show", {"model": "gemma4:26b"})
    assert calls[1][1]["format"]["required"] == ["entities"]
    assert json.loads(calls[1][1]["messages"][1]["content"]) == text


def test_literal_boundaries(model):
    model[0].append(evidence(("NAME", "Li")))
    out = sanitize_text("Li said Linux and Linus", multi_pass=1)
    assert out["redacted_text"] == "[NAME_001] said Linux and Linus"


def test_normalized_model_value_is_not_accepted(model):
    model[0].append(evidence(("PHONE", "+12025550100")))
    with pytest.raises(SanitizationError):
        sanitize_text("Call +1 (202) 555-0100", multi_pass=1, max_retries=0)


def test_no_model_in_rules_mode_and_safe_send(model):
    delivered = []
    send_redacted("user=Li kernel=Linux", delivered.append, mode="rules")
    assert delivered == ["user=[USER_001] kernel=Linux"]
    assert not model[1]


def test_untrusted_configuration_refused(monkeypatch, model):
    with pytest.raises(ValueError):
        sanitize_text(RAW, model="gemma4:26b-cloud")
    monkeypatch.setenv("OLLAMA_HOST", "https://example.invalid")
    with pytest.raises(SanitizationError):
        sanitize_text(RAW)
    assert not model[1]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"multi_pass": 0},
        {"multi_pass": -1},
        {"multi_pass": True},
        {"max_retries": -1},
        {"mode": "typo"},
        {"block_bytes": 50000},
    ],
)
def test_bad_options(kwargs):
    with pytest.raises(ValueError):
        sanitize_text(RAW, **kwargs)


@pytest.mark.parametrize(
    "content",
    [
        {"model_info": {}},
        {
            "model_info": {"general.architecture": "gemma4"},
            "remote_host": "https://example.invalid",
        },
        {"model_info": {"general.architecture": "gemma4"}, "remote_model": "alias"},
        {"model_info": {"general.architecture": "gemma4"}, "serving_context_length": 2048},
    ],
)
def test_preflight_is_pinned_and_receives_no_data(monkeypatch, content):
    outbound = []
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    class Connection:
        status = 200

        def __init__(self, host, port, timeout):
            assert (host, port) == ("127.0.0.1", 11434)
            assert timeout > 0

        def request(self, method, path, body, headers):
            outbound.append((method, path, json.loads(body)))

        def getresponse(self):
            return self

        def read(self, _):
            return json.dumps(content).encode()

        def close(self):
            pass

    monkeypatch.setattr(local.http.client, "HTTPConnection", Connection)
    with pytest.raises(SanitizationError):
        sanitize_text(RAW)
    assert outbound == [("POST", "/api/show", {"model": "gemma4:26b"})]


def test_aligned_lookahead_carries_cross_record_matches(model):
    model[0].extend([evidence(("NAME", "Ada\nExample")), EMPTY])
    case = PIISanitizer(block_bytes=10, multi_pass=1)
    result = case.sanitize_text("x Ada\nExample z")
    assert result["stats"]["blocks"] == 2
    assert result["redacted_text"] == "x [NAME_001]\n[NAME_002] z"
    assert case.restore_text(result["redacted_text"]) == "x Ada\nExample z"


def test_late_failure_is_atomic(model, tmp_path):
    model[0].extend([EMPTY, TimeoutError()])
    source, target = tmp_path / "in", tmp_path / "out"
    source.write_text("user=Li\nuser=Jo\n")
    with pytest.raises(SanitizationError):
        sanitize_file(source, target, block_bytes=10, multi_pass=1, max_retries=0)
    assert set(tmp_path.iterdir()) == {source}


def test_output_verifier_is_independent_of_rules(monkeypatch):
    monkeypatch.setattr(detect, "rules", lambda text: iter(()))
    with pytest.raises(SanitizationError, match="Residual"):
        sanitize_text(RAW, mode="rules")


def test_no_raw_release_on_cli_failure():
    args = [sys.executable, "-m", "pii_sanitizer", "--mode", "rules"]
    source = ("ok\n" * 23000 + "password=" + RAW + "x" * 70000).encode()
    proc = subprocess.run(args, input=source, capture_output=True, check=False)
    assert proc.returncode == 2 and not proc.stdout
    assert RAW.encode() not in proc.stderr


@pytest.mark.live
@pytest.mark.skipif(os.getenv("PII_TEST_LIVE") != "1", reason="requires local Gemma")
def test_live_model():
    result = sanitize_text("My name is Ada Example. Contact ada@example.org.")
    assert result["passes_completed"] == 3
    assert "Ada Example" not in json.dumps(result)
    assert "ada@example.org" not in json.dumps(result)
    assert any(e["type"] == "NAME" for e in result["entities_found"])


def test_independent_address_validation(monkeypatch):
    monkeypatch.setattr(detect, "rules", lambda text: iter(()))
    with pytest.raises(SanitizationError, match="Unmasked address"):
        sanitize_text("Some server 192.0.2.45", mode="rules")


def test_real_http_protocol_against_local_fixture(monkeypatch):
    # Exercise the actual stdlib HTTP client, including its signed-off host and path.
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, request))
            obj = (
                {"model_info": {"general.architecture": "gemma4"}}
                if self.path == "/api/show"
                else {
                    "message": {"content": evidence(("NAME", "Ada Example"))},
                    "done": True,
                    "done_reason": "stop",
                }
            )
            data = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    original = local.http.client.HTTPConnection
    with HTTPServer(("127.0.0.1", 0), Handler) as httpd:

        def route(host, port, timeout):
            assert (host, port) == ("127.0.0.1", 11434)
            return original(host, httpd.server_port, timeout=timeout)

        monkeypatch.delenv("OLLAMA_HOST", raising=False)
        monkeypatch.setenv("HTTP_PROXY", "http://nonexistent.invalid")
        monkeypatch.setattr(local.http.client, "HTTPConnection", route)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            result = sanitize_text(RAW)
        finally:
            httpd.shutdown()
            thread.join()
    assert result["redacted_text"] == "[NAME_001] <[EMAIL_001]>"
    assert [path for path, _ in requests] == ["/api/show"] + ["/api/chat"] * 3
    assert RAW not in str(requests[0])
