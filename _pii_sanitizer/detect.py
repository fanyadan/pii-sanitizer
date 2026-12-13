"""Local recognizers. Every position refers to the unchanged input string."""

import ipaddress
import re
from dataclasses import dataclass

from . import SanitizationError

# A model must never be able to put arbitrary text into a placeholder.
TYPES = frozenset(
    [
        "NAME",
        "USER",
        "EMAIL",
        "PHONE",
        "ADDRESS",
        "LOCATION",
        "ORGANIZATION",
        "PROJECT",
        "HOST",
        "DOMAIN",
        "IP",
        "MAC",
        "UUID",
        "SERIAL",
        "SECRET",
        "PASSWORD",
        "TOKEN",
        "API_KEY",
        "NATIONAL_ID",
        "ID_CARD",
        "SSN",
        "PASSPORT",
        "DRIVER_LICENSE",
        "EMPLOYEE_ID",
        "DOB",
        "SALARY",
        "IBAN",
        "CREDIT_CARD",
        "BANK_ACCOUNT",
        "MRN",
        "POLICY_NUMBER",
        "CLAIM_ID",
        "OTHER",
    ]
)
TOKEN = re.compile(r"\[(" + "|".join(sorted(TYPES)) + r")_([0-9]{3,})\]")
PRIORITY = (
    "SECRET",
    "PASSWORD",
    "TOKEN",
    "API_KEY",
    "EMAIL",
    "IP",
    "MAC",
    "UUID",
    "ID_CARD",
    "SSN",
    "CREDIT_CARD",
    "IBAN",
    "PHONE",
)


@dataclass(frozen=True, order=True)
class Span:
    start: int
    end: int
    kind: str


def literal_spans(text: str, value: str, kind: str):
    """Resolve literal evidence here. English token edges protect Li in Linux."""
    if kind not in TYPES or not isinstance(value, str) or not value.strip():
        raise SanitizationError("Invalid entity evidence")
    edge = r"[A-Za-z0-9_]"
    left = rf"(?<!{edge})" if re.fullmatch(edge, value[0]) else ""
    right = rf"(?!{edge})" if re.fullmatch(edge, value[-1]) else ""
    for match in re.finditer(left + re.escape(value) + right, text):
        yield Span(*match.span(), kind)


def merge(spans: list[Span], size: int) -> list[Span]:
    """Unite intersecting ranges, including partial overlaps. Preserve adjacency."""
    result: list[Span] = []
    for hit in sorted(set(spans), key=lambda h: (h.start, -h.end, h.kind)):
        if hit.kind not in TYPES or not (0 <= hit.start < hit.end <= size):
            raise SanitizationError("Invalid detection range")
        if not result or result[-1].end <= hit.start:
            result.append(hit)
            continue
        old = result[-1]
        if old.start == hit.start and old.end == hit.end:
            kind = next((k for k in PRIORITY if k in (old.kind, hit.kind)), old.kind)
            result[-1] = Span(old.start, old.end, kind)
        elif hit.end > old.end:
            result[-1] = Span(old.start, hit.end, "OTHER")
    return result


# Use horizontal whitespace in field expressions. Newlines delimit log records.
_FIELD = r"""["']?[ \t]*[:=：][ \t]*"""
_PREFIX = r"(?<![A-Za-z0-9/])"
_SECRET = (
    _PREFIX
    + r"(?:pass(?:word|wd)|pwd|secret(?:[_-]?key)?|(?:api|access|private)[_-]?key|(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|authorization|cookie|set-cookie|密码|密钥)"
)
_FIELD_VALUE = r"""([^\s,;"'{}<>\[\]，。；]+)"""
_FIELD_SECRET = re.compile(_SECRET + _FIELD, re.IGNORECASE)
_QUOTED = {
    '"': re.compile(r'"((?:\\[^\r\n]|[^"\\\r\n])*)"'),
    "'": re.compile(r"'((?:''|\\[^\r\n]|[^'\\\r\n])*)'"),
}
_LINE_VALUE = re.compile(r"[^\r\n]+")
_TRAILING_FIELD = re.compile(r"(?:(?<![ \t])[ \t]+|(?<=[,;]))(?=#|[\w.-]+[ \t]*=)")
_AUTH = re.compile(r"(?:Bearer|Basic)[ \t]+", re.IGNORECASE)
_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_FIELDS = (
    ("USER", r"user(?:name)?|login|account_name|用户(?:名)?"),
    ("NAME", r"full[ _-]?name|姓名"),
    ("EMAIL", r"e-?mail|邮箱"),
    ("SERIAL", r"serial(?:[ _-]?number)?|asset[ _-]?tag|序列号"),
    ("EMPLOYEE_ID", r"employee[ _-]?id|工号"),
    ("MRN", r"mrn|病历号"),
    ("POLICY_NUMBER", r"policy[ _-]?(?:no|number|id)|保单号"),
)
_QUOTED_FIELDS = [
    (kind, re.compile(_PREFIX + "(?:" + key + ")" + _FIELD + r"""(?=["'])""", re.IGNORECASE))
    for kind, key in _FIELDS
]
_PATTERNS = [
    (kind, re.compile(_PREFIX + "(?:" + key + ")" + _FIELD + _FIELD_VALUE, re.IGNORECASE))
    for kind, key in _FIELDS
]
_PATTERNS += [
    (kind, re.compile(pattern, re.IGNORECASE))
    for kind, pattern in (
        (
            "HOST",
            _PREFIX
            + r"(?:host(?:name)?|node(?:name)?|peer|server|client|src_host|dst_host|主机名)"
            + _FIELD
            + r"""["']?"""
            + r"([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)",
        ),
        ("USER", r"(?<![a-z0-9._-])([a-z0-9._-]+)@(?=[a-z0-9_-]+:[/~])"),
        ("HOST", r"(?<=[a-z0-9_])@([a-z0-9_-]+)(?=:[/~])"),
        (
            "EMAIL",
            r"(?<![a-z0-9._%+\-])([a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+)(?![a-z0-9\-])",
        ),
        ("IP", r"(?<![a-z0-9_.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![a-z0-9_]|\.\d)"),
        ("MAC", r"(?<![0-9a-f])((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})(?![0-9a-f])"),
        ("UUID", r"(?<![0-9a-f])([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})(?![0-9a-f])"),
        ("USER", r"/(?:home|Users)/([^/\s:]+)"),
        (
            "HOST",
            r"(?m)^(?:<\d+>)?(?:[a-z]{3}[ \t]+\d{1,2}[ \t]+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.+\-Z]+)[ \t]+([a-z0-9_-][a-z0-9_.-]*)(?=[ \t])",
        ),
        ("HOST", r"\bNFS:[ \t]+server[ \t]+([a-z0-9_.-]+)"),
        ("SSN", r"(?<!\d)(\d{3}-\d{2}-\d{4})(?!\d)"),
        ("ID_CARD", r"(?<!\d)(\d{17}[\dx])(?!\d)"),
        ("PHONE", r"(?<![0-9a-z_.])((?:\+?86[ -]?)?1[3-9]\d{9})(?![0-9a-z_.])"),
        (
            "PHONE",
            r"(?<![0-9a-z_.])((?:\+?1[ -]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]\d{4})(?![0-9a-z_]|\.\d)",
        ),
        ("PHONE", r"(?<![a-z0-9])(\+[1-9]\d{7,14})(?!\d)"),
        ("CREDIT_CARD", r"(?<![\da-z.])(\d(?:[ -]?\d){12,18})(?![\da-z]|\.\d)"),
        ("IBAN", r"(?<![a-z0-9])([a-z]{2}\d{2}(?:[ ]?[a-z0-9]){11,30})(?![a-z0-9])"),
        ("SECRET", r"\b(?:Bearer|Basic)[ \t]+([a-z0-9._~+/=-]{6,})"),
        ("SECRET", r"\b[a-z][a-z0-9+.-]*://([^/\s@]+)@"),
        (
            "API_KEY",
            r"(?<![a-z0-9])((?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[a-z0-9_]{20,}|sk-[a-z0-9_-]{16,})",
        ),
        ("TOKEN", r"(?<![a-z0-9])(eyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+)"),
    )
]
_FQDN = re.compile(
    r"(?<![a-z0-9_.-])((?:[a-z0-9][a-z0-9_-]{0,62}\.)+[a-z]{2,24})(?![a-z0-9_.-])", re.IGNORECASE
)
_PATTERNS.append(("HOST", _FQDN))

# Brackets and scope suffixes are outside the address, as are IPv4 port numbers.
_V6 = re.compile(r"(?<![a-zA-Z0-9_:])([0-9a-fA-F:]{2,45}(?:\.\d{1,3}){0,3})(?![a-zA-Z0-9_:])")
_TECH_SUFFIXES = {
    "service",
    "target",
    "slice",
    "socket",
    "timer",
    "mount",
    "scope",
    "conf",
    "log",
    "txt",
    "gz",
    "xz",
    "so",
    "ko",
    "py",
    "sh",
    "json",
    "yaml",
    "xml",
    "sys",
}


_TCP_DUMP = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})\.\d{1,5}(?= > |: )")
_IBAN_LENGTH = {
    "DE": 22,
    "GB": 22,
    "ES": 24,
    "FR": 27,
    "NL": 18,
    "CH": 21,
    "IT": 27,
    "BE": 16,
    "PL": 28,
    "AT": 20,
    "BR": 29,
}


def luhn(value: str) -> bool:
    digits = [int(d) for d in value if d.isdecimal()][::-1]
    return (
        sum((2 * d - 9 if d > 4 else 2 * d) if i % 2 else d for i, d in enumerate(digits)) % 10
        == 0
    )


def check_continuation(line: str, previous: int | None) -> int | None:
    """Track a bare field across blank records, even across block boundaries."""
    if not line.strip():
        return previous
    indent = len(line) - len(line.lstrip(" \t"))
    if previous is not None and indent > previous:
        raise SanitizationError("Unsupported multiline secret")
    match = _FIELD_SECRET.search(line)
    if match and line[match.end() : match.end() + 1] not in _QUOTED:
        return indent
    return None


def secret_fragments(value: str):
    """Conservative masking may cover a comment or several log assignments.

    Check the individual credentials too. This never shortens the redaction.
    """
    first, *fields = _TRAILING_FIELD.split(value)
    yield first.rstrip(" \t,;")
    for field in fields:
        match = _FIELD_SECRET.match(field)
        if match:
            raw = field[match.end() :].rstrip(" \t,;")
            quoted = _QUOTED.get(raw[:1])
            if quoted:
                complete = quoted.fullmatch(raw)
                if not complete:
                    raise SanitizationError("Ambiguous quoted secret")
                raw = complete[1]
            yield raw


def secret_fields(text: str):
    """Honor explicit quotes. A bare secret can contain spaces and delimiters."""
    covered_until = 0
    for m in _FIELD_SECRET.finditer(text):
        if m.start() < covered_until:
            continue
        pos = m.end()
        if m[0].lower().startswith("authorization"):
            auth = _AUTH.match(text, pos)
            if auth:
                pos = auth.end()
        if pos == len(text):
            continue
        if text[pos] in "\r\n":
            raise SanitizationError("Unsupported multiline secret")
        if text[pos] in _QUOTED:
            quoted = _QUOTED[text[pos]].match(text, pos)
            if not quoted:
                raise SanitizationError("Unterminated quoted secret")
            covered_until = quoted.end()
            if covered_until < len(text) and text[covered_until] not in " \t\r\n,;}]":
                raise SanitizationError("Ambiguous quoted secret")
            if quoted.group(1) and not TOKEN.fullmatch(quoted.group(1)):
                yield Span(*quoted.span(1), "SECRET")
            continue

        # In unstructured text even " k=v" or " #..." may be part of the
        # secret. Mask the whole remainder of the record in ambiguous cases.
        raw = _LINE_VALUE.match(text, pos)
        if not raw or raw[0].startswith(("|", ">")) or raw[0].rstrip().endswith("\\"):
            raise SanitizationError("Unsupported secret format")
        covered_until = raw.end()
        if not TOKEN.fullmatch(raw[0]):
            yield Span(*raw.span(), "SECRET")


def rules(text: str):
    if _KEY_BLOCK.search(text):
        raise SanitizationError("Private key blocks require separate handling")
    yield from secret_fields(text)
    for kind, pattern in _QUOTED_FIELDS:
        for match in pattern.finditer(text):
            quoted = _QUOTED[text[match.end()]].match(text, match.end())
            if not quoted:
                raise SanitizationError("Unterminated identity field")
            if quoted[1] and not TOKEN.fullmatch(quoted[1]):
                yield Span(*quoted.span(1), kind)
    for packet in _TCP_DUMP.finditer(text):
        try:
            ipaddress.IPv4Address(packet[1])
        except ValueError:
            continue
        yield Span(*packet.span(1), "IP")
    for kind, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            value = m[1]
            if TOKEN.fullmatch(value):
                continue
            if kind == "EMAIL":
                if re.search(r"@\d+\.service$", value):
                    continue
                if re.search(r"://[^/\s@]*$", text[: m.start(1)]):
                    continue
            if kind == "IBAN":
                length = _IBAN_LENGTH.get(value[:2].upper())
                if length:
                    positions = [i for i, c in enumerate(value) if c != " "]
                    if len(positions) >= length:
                        yield Span(m.start(1), m.start(1) + positions[length - 1] + 1, "IBAN")
                        continue
            if kind == "IP":
                try:
                    ipaddress.IPv4Address(value)
                except ValueError:
                    continue
            if pattern is _FQDN and value.lower().rsplit(".", 1)[-1] in _TECH_SUFFIXES:
                continue
            if kind == "CREDIT_CARD" and not luhn(value):
                continue
            yield Span(*m.span(1), kind)
    for match in _V6.finditer(text):
        value = match[1]
        if "::" not in value and value.count(":") != 7:
            continue
        try:
            ipaddress.IPv6Address(value)
        except ValueError:
            continue
        yield Span(*match.span(1), "IP")


def load_ner(model: str):
    """Load only an explicitly installed spaCy pipeline. Never fetch weights."""
    try:
        import spacy

        pipeline = spacy.load(model)
        if not {"ner", "entity_ruler", "span_ruler"}.intersection(pipeline.pipe_names):
            raise ValueError
        return pipeline
    except Exception:  # noqa: BLE001 - hide third-party diagnostics
        raise SanitizationError("Local NER pipeline unavailable") from None


def ner_spans(pipeline, text: str):
    labels = {
        "PERSON": "NAME",
        "PER": "NAME",
        "ORG": "ORGANIZATION",
        "LOC": "LOCATION",
        "GPE": "LOCATION",
        "FAC": "LOCATION",
    }
    try:
        for ent in pipeline(text).ents:
            if ent.label_ in labels:
                yield Span(ent.start_char, ent.end_char, labels[ent.label_])
    except Exception:  # noqa: BLE001 - hide third-party diagnostics
        raise SanitizationError("NER inference failed") from None
