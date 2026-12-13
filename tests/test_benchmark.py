import json

import pytest
import verify

from _pii_sanitizer import local


def test_offline_corpus_regression():
    samples = tuple(verify.full_corpus())
    assert len(set(samples)) == len(samples) >= 500
    full = verify.benchmark(samples, mode="rules")
    assert full["tp"] >= 892
    assert full["controls"] >= 104
    assert full["fp"] == full["blocked"] == full["changed_controls"] == 0
    assert full["fn"] <= 76


def test_compare_uses_the_same_corpus_and_changes_reasoning(monkeypatch, capsys):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    requests = []

    def post(path, body):
        if path == "/api/show":
            return {"model_info": {"general.architecture": "fixture"}}
        requests.append(body)
        return {"done": True, "done_reason": "stop", "message": {"content": '{"entities":[]}'}}

    monkeypatch.setattr(local, "_post", post)
    args = ["--mode", "hybrid", "--model", "gemma4:e2b", "--passes", "1", "--compare-think"]
    assert verify.main(args) == 0
    output = capsys.readouterr().out
    assert "Ada Example" not in output
    quiet, reasoning = json.loads(output)
    assert quiet["model"] == reasoning["model"] == "gemma4:e2b"
    assert quiet["think"] is False and reasoning["think"] is True
    assert quiet["tp"] == reasoning["tp"] == 28
    assert quiet["samples"] == reasoning["samples"] == 25
    assert quiet["passes"] == reasoning["passes"] == 1
    runs = [[r["messages"] for r in requests if r["think"] == value] for value in (False, True)]
    assert runs[0] == runs[1] and len(runs[0]) == 26  # includes warm-up


def test_failed_documents_are_counted_and_break_the_benchmark(monkeypatch, capsys):
    monkeypatch.setattr(verify, "SAMPLES", ("password: |\n  {dummy}", "token: >\n  unknown"))
    assert verify.main(["--suite", "smoke"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["blocked"] == 2 and result["blocked_controls"] == 1
    assert result["fn"] == 1


@pytest.mark.parametrize("option", ["--think", "--compare-think"])
def test_reasoning_options_require_hybrid(option):
    with pytest.raises(SystemExit) as error:
        verify.main([option])
    assert error.value.code == 2
