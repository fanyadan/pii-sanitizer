import json
import stat
import subprocess
import sys

import pytest

from pii_sanitizer import PIISanitizer, SanitizationError, sanitize_file, sanitize_text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("user=Li kernel=Linux", "user=[USER_001] kernel=Linux"),
        ("admin@service.example.org", "[EMAIL_001]"),
        (
            "联系：13800138000，身份证 110101199001011234",
            "联系：[PHONE_001]，身份证 [ID_CARD_001]",
        ),
        ("user@1000.service started", "user@1000.service started"),
        ("XX SSN 123-45-6789", "XX SSN [SSN_001]"),
        ("Card 4111 1111 1111 1111", "Card [CREDIT_CARD_001]"),
        ("IBAN DE89 3704 0044 0532 0130 00 is here", "IBAN [IBAN_001] is here"),
        ("[2001:db8::2]:22 [::ffff:192.0.2.4]:80", "[[IP_001]]:22 [[IP_002]]:80"),
        ("192.0.2.3.2222 > 203.0.113.2.22: Flags", "[IP_001].2222 > [IP_002].22: Flags"),
        ("mac=ab:cd:ef:01:23:45", "mac=[MAC_001]"),
        ("API_KEY='two words' password=canary", "API_KEY='[SECRET_001]' password=[SECRET_002]"),
        (
            '{"password": "a\\"b", "username":"Lee"}',
            '{"password": "[SECRET_001]", "username":"[USER_001]"}',
        ),
        ("Authorization: Bearer examplevalue", "Authorization: Bearer [SECRET_001]"),
        ("Serial Number: ZX0012345", "Serial Number: [SERIAL_001]"),
        ("UUID 7e56d208-7754-4b8c-b956-962ccd260b66", "UUID [UUID_001]"),
        ("host=node.example:22 /home/kai/.config", "host=[HOST_001]:22 /home/[USER_001]/.config"),
        (
            "postgres://user:fake@db.example:5432/config",
            "postgres://[SECRET_001]@[HOST_001]:5432/config",
        ),
        ("[HOST_001] host=other", "[HOST_001] host=[HOST_002]"),
        (
            "Linux 5.14.21-150500.55.83.1-default mempool_free+0x12/0x30",
            "Linux 5.14.21-150500.55.83.1-default mempool_free+0x12/0x30",
        ),
        (
            "[ 243.123] PID: 716 CPU: 2 kworker/12:1 [ffffffff81222d03]",
            "[ 243.123] PID: 716 CPU: 2 kworker/12:1 [ffffffff81222d03]",
        ),
        ("", ""),
        (" \r\n", " \r\n"),
    ],
)
def test_rules_roundtrip(text, expected):
    case = PIISanitizer(mode="rules")
    result = case.sanitize_text(text)
    assert result["redacted_text"] == expected
    assert result["passes_completed"] == 0
    assert case.restore_text(expected) == text
    assert sanitize_text(expected, mode="rules")["redacted_text"] == expected
    assert "original_value" not in json.dumps(result)


@pytest.mark.parametrize(
    "bad",
    [
        "-----BEGIN PRIVATE KEY-----\nsample\n",
        "secret: |\ntext",
        "password='unclosed",
        "test\x00test",
    ],
)
def test_unsupported_input_blocked(bad):
    with pytest.raises(SanitizationError):
        sanitize_text(bad, mode="rules")


def test_cross_file_and_cross_block_preserves_topology_and_crlf(tmp_path):
    case = PIISanitizer(mode="rules", block_bytes=90)

    def record(i):
        return f"Dec 12 10:32:18 hana-prod-0{i} kernel: NFS: server 192.0.2.41 not responding\r\n"

    for i in (1, 2):
        src, dst = tmp_path / f"n{i}", tmp_path / f"out{i}"
        src.write_bytes(record(i).encode() * 50)
        out = case.sanitize_file(src, dst, include_text=False)
        assert "redacted_text" not in out and out["stats"]["blocks"] == 50
        assert stat.S_IMODE(dst.stat().st_mode) == 0o600
        expect = (
            record(i).replace(f"hana-prod-0{i}", f"[HOST_00{i}]").replace("192.0.2.41", "[IP_001]")
        )
        assert dst.read_bytes() == expect.encode() * 50
        assert case.restore_text(dst.read_bytes().decode()) == record(i) * 50
        assert out["stats"]["total_entities"] == 100


def test_inplace_and_symlink_refused(tmp_path):
    path = tmp_path / "input"
    path.write_text("user=fake")
    link = tmp_path / "link"
    link.symlink_to(path)
    hard = tmp_path / "hard"
    hard.hardlink_to(path)
    for target in [path, link, hard]:
        with pytest.raises(SanitizationError):
            sanitize_file(path, target, mode="rules")
    assert path.read_text() == "user=fake"


def test_invalid_utf8_cannot_replace_existing_file(tmp_path):
    raw = tmp_path / "raw"
    dst = tmp_path / "output"
    raw.write_bytes(b"user=canary\n" * 3000 + b"\xff")
    dst.write_bytes(b"untouched")
    with pytest.raises(UnicodeError):
        sanitize_file(raw, dst, mode="rules")
    assert dst.read_bytes() == b"untouched"


def test_cli_stdout_and_stats_separate():
    proc = subprocess.run(
        [sys.executable, "-m", "pii_sanitizer", "--mode", "rules", "--stats"],
        input=b"user=canary\r\n",
        capture_output=True,
        check=True,
    )
    assert proc.stdout == b"user=[USER_001]\r\n"
    assert json.loads(proc.stderr)["total_entities"] == 1


def test_optional_vault_cli_roundtrip_and_tamper(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")

    def cli(*args, ok=True):
        result = subprocess.run(
            [sys.executable, "-m", "pii_sanitizer", *args], capture_output=True, check=False
        )
        assert result.returncode == (0 if ok else 2)
        assert b"canary" not in result.stdout + result.stderr
        return result

    key, vault, src, out, restored = [
        tmp_path / name for name in ("key", "vault", "in", "out", "plain")
    ]
    src.write_bytes(b"user=canary\r\nhost=demo\r\n")
    cli("--generate-key", key)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    cli("--generate-key", key, ok=False)
    opts = ["--key-file", key, "--map", vault]
    cli("--mode", "rules", *opts, src, "-o", out)
    assert b"canary" not in vault.read_bytes() + out.read_bytes()
    monkeypatch.setenv("PII_SANITIZER_MODEL", "unapproved-configured-tag")
    monkeypatch.delenv("PII_SANITIZER_ALLOW_MODELS", raising=False)
    cli(src, "-o", restored, ok=False)
    assert not restored.exists()
    cli("--restore", *opts, out, "-o", restored)
    assert restored.read_bytes() == src.read_bytes()
    restored.unlink()
    key.chmod(0o644)
    cli("--restore", *opts, out, "-o", restored, ok=False)
    key.chmod(0o600)
    vault.write_bytes(b"Z" + vault.read_bytes()[2:])
    cli("--restore", *opts, out, "-o", restored, ok=False)
    assert not restored.exists()


def test_ner_uses_only_local_pipeline(tmp_path):
    spacy = pytest.importorskip("spacy")
    pipeline = spacy.blank("en")
    pipeline.add_pipe("entity_ruler").add_patterns([{"label": "PERSON", "pattern": "Ada Example"}])
    pipeline.to_disk(tmp_path)
    assert (
        sanitize_text("Owner Ada Example", mode="rules", ner_model=str(tmp_path))["redacted_text"]
        == "Owner [NAME_001]"
    )
    with pytest.raises(SanitizationError):
        PIISanitizer(mode="rules", ner_model=str(tmp_path / "absent"))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("host=alpha alias=alpha", "host=[HOST_001] alias=[HOST_001]"),
        ("root@node7:/home/operator", "[USER_001]@[HOST_001]:/home/[USER_002]"),
        ('user="Some User" full_name="Jane Example"', 'user="[USER_001]" full_name="[NAME_001]"'),
        ("Cookie: uid=abc; session=example", "Cookie: [SECRET_001]"),
        ("Authorization: Digest nonce=test, realm=example", "Authorization: [SECRET_001]"),
        ("password=example,embedded,commas", "password=[SECRET_001]"),
        ("密钥：test-value", "密钥：[SECRET_001]"),
    ],
)
def test_additional_formats(text, expected):
    assert sanitize_text(text, mode="rules")["redacted_text"] == expected


def test_terms_local_only(tmp_path):
    words = tmp_path / "names"
    words.write_text("李明\nBlue Orchard\nLi\n", encoding="utf-8")
    source = "李明 of Blue Orchard and Li on Linux".encode()
    proc = subprocess.run(
        [sys.executable, "-m", "pii_sanitizer", "--mode", "rules", "--terms-file", words],
        input=source,
        capture_output=True,
        check=True,
    )
    assert proc.stdout == b"[OTHER_001] of [OTHER_002] and [OTHER_003] on Linux"
    assert not proc.stderr


def test_case_reuses_simple_names_across_blocks():
    case = PIISanitizer(mode="rules", block_bytes=14)
    text = "host=hana01\nunrelated\nfrom hana01\n"
    assert (
        case.sanitize_text(text)["redacted_text"]
        == "host=[HOST_001]\nunrelated\nfrom [HOST_001]\n"
    )
    assert case.sanitize_text("to hana01")["redacted_text"] == "to [HOST_001]"


@pytest.mark.parametrize(
    "sample",
    [
        "token: >-\n  hidden",
        "token: |\n  hidden",
        "password: \n  hidden",
        "token=[SECRET_001]extra",
    ],
)
def test_multiline_and_ambiguous_secrets_blocked(sample):
    with pytest.raises(SanitizationError):
        sanitize_text(sample, mode="rules")
