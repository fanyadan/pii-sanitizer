"""Publication checks against the final case map, independent of block order."""

import subprocess
import sys

import pytest

from _pii_sanitizer import detect, local
from _pii_sanitizer.storage import Mapping
from pii_sanitizer import PIISanitizer, SanitizationError, sanitize_file, send_redacted


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    ("field", "repeat"),
    [
        ("password=DemoCanary42", "retry DemoCanary42"),
        ('full_name="Ada Example"', "approved by Ada Example"),
        ("secret: two words here", "retry two words here"),
        ("姓名：王小明", "请王小明确认"),
        ("token=alpha+beta/99!", "retry alpha+beta/99!"),
        ("password=Sample9 host=db", "retry Sample9"),
        ("secret: two words # demo", "retry two words"),
        ("token=trailing  ", "retry trailing"),
        ("password=abc token=Test99", "retry Test99"),
        ("password=abc;token=Test99", "retry Test99"),
        ("password=abc token='A B'", "retry A B"),
    ],
)
def test_verify_complete_document(field, repeat, reverse, tmp_path):
    first, last = (repeat, field) if reverse else (field, repeat)
    text = first + "\r\n" + "heartbeat\r\n" * 10 + last + "\r\n"
    released = []
    with pytest.raises(SanitizationError, match="known value"):
        send_redacted(text, released.append, mode="rules", block_bytes=30)
    assert released == []
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.write_bytes(text.encode())
    dst.write_bytes(b"previous")
    with pytest.raises(SanitizationError, match="known value"):
        sanitize_file(src, dst, mode="rules", block_bytes=30, include_text=False)
    assert dst.read_bytes() == b"previous"
    assert set(tmp_path.iterdir()) == {src, dst}


def test_hybrid_checks_evidence_learned_in_last_block(monkeypatch):
    def post(path, request):
        if path == "/api/show":
            return {"model_info": {"general.architecture": "fixture"}}
        text = request["messages"][-1]["content"]
        content = (
            '{"entities":[{"type":"PROJECT","original_value":"Blue Orchard"}]}'
            if "project" in text
            else '{"entities":[]}'
        )
        return {"done": True, "done_reason": "stop", "message": {"content": content}}

    monkeypatch.setattr(local, "_post", post)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.delenv("PII_SANITIZER_MODEL", raising=False)
    case = PIISanitizer(block_bytes=32)
    text = "see Blue Orchard\n" + "heartbeat\n" * 10 + "project Blue Orchard\n"
    with pytest.raises(SanitizationError, match="known value"):
        case.sanitize_text(text)


def test_verification_reuses_prior_case_values_and_preserves_boundaries():
    case = PIISanitizer(mode="rules")
    case.sanitize_text("password=Li\ntoken=SECRET_001\nsecret=alpha.17\n")
    text = "Linux, Linus, XLi, alpha.178, password=safe\n"
    result = case.sanitize_text(text)
    assert result["redacted_text"] == "Linux, Linus, XLi, alpha.178, password=[SECRET_004]\n"
    with pytest.raises(SanitizationError, match="known value"):
        case.sanitize_text("retry alpha.17\n")


def test_verification_checks_loaded_map(tmp_path):
    key = pytest.importorskip("cryptography.fernet").Fernet.generate_key()
    case = PIISanitizer(mode="rules")
    case.sanitize_text('password="demo token"')
    case.save_mapping(tmp_path / "case", key)
    other = PIISanitizer(mode="rules")
    other.load_mapping(tmp_path / "case", key)
    with pytest.raises(SanitizationError, match="known value"):
        other.sanitize_text("retry demo token")


def test_index_matches_literal_boundaries_even_with_shared_prefixes_and_suffixes():
    values = ["Blue Orchard West", "Orchard", "a-a-a-b", "a-a-c", "节点甲", "node.4", "Li"]
    mapping = Mapping()
    for value in values:
        mapping.token("OTHER", value)
    for line in [
        "Blue Orchard East",
        "Blue Orchards",
        "x Orchard",
        "node.41",
        "node.4_",
        "Li inside",
        "Linux",
        "请联系节点甲处理",
        "a-a-a-a-c",
        "a-a-a-a-d",
        "foo/node.4/log",
    ]:
        if any(list(detect.literal_spans(line, v, "OTHER")) for v in values):
            with pytest.raises(SanitizationError, match="known value"):
                mapping.verify_document([line])
        else:
            mapping.verify_document([line])


@pytest.mark.parametrize("to_file", [False, True])
def test_no_publication_on_late_discovery(tmp_path, to_file):
    output = tmp_path / "clean"
    args = ["-o", output] if to_file else []
    text = b"retry DemoCanary42\n" + b"heartbeat\n" * 7000 + b"password=DemoCanary42\n"
    proc = subprocess.run(
        [sys.executable, "-m", "pii_sanitizer", "--mode", "rules", *args],
        input=text,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 2 and not proc.stdout
    assert b"known value" in proc.stderr and b"DemoCanary42" not in proc.stderr
    assert not output.exists()


def test_failed_document_preserves_vault_and_terms_can_resolve_it(tmp_path):
    pytest.importorskip("cryptography")
    key, vault, terms = (tmp_path / name for name in ("key", "map", "terms"))
    cli = [sys.executable, "-m", "pii_sanitizer"]
    subprocess.run([*cli, "--generate-key", key], check=True)
    args = [*cli, "--mode", "rules", "--map", vault, "--key-file", key]
    subprocess.run(args, input=b"host=demo\n", capture_output=True, check=True)
    before = vault.read_bytes()
    text = b"retry DemoCanary42\n" + b"heartbeat\n" * 7000 + b"password=DemoCanary42\n"
    blocked = subprocess.run(args, input=text, capture_output=True, check=False)
    assert blocked.returncode == 2 and not blocked.stdout
    assert vault.read_bytes() == before
    terms.write_text("DemoCanary42\n")
    safe = subprocess.run(
        [*args, "--terms-file", terms], input=text, capture_output=True, check=True
    )
    assert safe.stdout == text.replace(b"DemoCanary42", b"[OTHER_001]")
    case = PIISanitizer(mode="rules")
    case.load_mapping(vault, key.read_bytes())
    assert case.restore_text(safe.stdout.decode()).encode() == text


@pytest.mark.parametrize(
    "source",
    [
        "password: demo phrase remains",
        "  password = demo phrase remains",
        "密钥：测试 内容 保密",
        "api_key: alpha # tail",
        "token: a\tquoted'part here",
        "secret: ;not-empty",
        "password: Bearer part two",
        "password=demo phrase remains, with spaces",
    ],
)
def test_secret_must_cover_complete_value(source):
    case = PIISanitizer(mode="rules")
    text = source + "\r\nhost=node42\r\n"
    clean = case.sanitize_text(text)["redacted_text"]
    assert clean.endswith("[SECRET_001]\r\nhost=[HOST_001]\r\n")
    assert clean.split("[SECRET_001]")[0].rstrip().endswith((":", "：", "="))
    assert case.restore_text(clean) == text
    assert PIISanitizer(mode="rules").sanitize_text(clean)["redacted_text"] == clean


@pytest.mark.parametrize(
    "text",
    [
        "password: demo phrase \\\ncontinued",
        "password: demo phrase\n  continued",
        "password: demo\n" + "\n" * 80 + "  continued",
        "password='first'last",
        "password: >-\n  continued",
        "token: [SECRET_001] trailing text",
    ],
)
def test_ambiguous_secret_blocks(text):
    with pytest.raises(SanitizationError):
        PIISanitizer(mode="rules", block_bytes=40).sanitize_text(text)


def test_escaped_yaml_and_adjacent_configuration_fields():
    text = "  password: 'demo''quoted tail'\n  token: sample key\n\n  host=node\n"
    case = PIISanitizer(mode="rules")
    result = case.sanitize_text(text)
    assert result["redacted_text"] == (
        "  password: '[SECRET_001]'\n  token: [SECRET_002]\n\n  host=[HOST_001]\n"
    )
    assert case.restore_text(result["redacted_text"]) == text
