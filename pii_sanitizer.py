#!/usr/bin/env python3
"""Local redaction for UTF-8 text, support cases and Linux diagnostics."""

import io
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path

from _pii_sanitizer import SanitizationError, detect, local
from _pii_sanitizer.detect import TOKEN, Span
from _pii_sanitizer.local import resolve_model, set_default_model
from _pii_sanitizer.storage import Mapping, atomic_text

__all__ = [
    "PIISanitizer",
    "SanitizationError",
    "resolve_model",
    "sanitize_file",
    "sanitize_text",
    "send_redacted",
    "set_default_model",
]
# Budget the escaped JSON body, with room for one complete look-ahead record.
_MAX_BLOCK = 3072
_MAX_RULE_BLOCK = 64 * 1024
_ADDRESS = re.compile(r"(?<![a-zA-Z0-9_.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![a-zA-Z0-9_]|\.\d)")
_RESIDUAL = re.compile(
    r"""(?ix)(?:\b(?:bearer|basic)\s+[a-z0-9._~+/=-]{8,}"""
    r"""|(?<![a-z0-9._%+-])[a-z0-9._%+-]+@(?!\d+\.service\b)[a-z0-9.-]+\.[a-z]{2,}"""
    r"""|-----BEGIN[ ]+[A-Z0-9 ]*PRIVATE[ ]KEY-----"""
    r"""|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b)"""
)


def _windows(stream, limit):
    """Emit whole records with one overlapping line. Bound even newline-free reads."""
    lines = []
    size = 0
    secret_indent = None
    while True:
        line = stream.readline(limit + 1)
        if not line:
            break
        cost = len(json.dumps(line, ensure_ascii=False).encode("utf-8")) - 2
        if cost > limit:
            raise SanitizationError("Oversized record. Split it locally at a safe boundary")
        if "\x00" in line:
            raise SanitizationError("Binary data is unsupported")
        secret_indent = detect.check_continuation(line, secret_indent)
        if size + cost > limit:
            yield "".join(lines), line
            lines, size = [], 0
        lines.append(line)
        size += cost
    if lines:
        yield "".join(lines), ""


def _partition(text, boundary, spans):
    """Carry evidence from look-ahead into the next batch without losing line breaks."""
    current, pending = [], []
    for hit in spans:
        if not 0 <= hit.start < hit.end <= len(text):
            raise SanitizationError("Invalid source range")
        if TOKEN.search(text, hit.start, hit.end):
            raise SanitizationError("Entity intersects a reserved token")
        for line in re.finditer(r"[^\r\n]+", text[hit.start : hit.end]):
            start, end = hit.start + line.start(), hit.start + line.end()
            if start >= boundary:
                pending.append(Span(start - boundary, end - boundary, hit.kind))
            else:
                current.append(Span(start, end, hit.kind))
    return detect.merge(current, boundary), pending


def _verify(original, redacted, mapping):
    # Exact reconstruction checks both mapping identity and unmodified bytes.
    if mapping.restore(redacted) != original:
        raise SanitizationError("Integrity verification failed")
    if _RESIDUAL.search(redacted) or next(detect.rules(redacted), None) is not None:
        raise SanitizationError("Residual sensitive data detected")
    for match in _ADDRESS.finditer(redacted):
        try:
            ipaddress.IPv4Address(match[0])
        except ValueError:
            continue
        raise SanitizationError("Unmasked address in output")


class PIISanitizer:
    """One instance per trusted case. Use sequentially to share pseudonyms across files."""

    def __init__(
        self,
        model=None,
        *,
        multi_pass=3,
        max_retries=1,
        mode="hybrid",
        ner_model=None,
        terms=(),
        progress=None,
        block_bytes=None,
        think=False,
    ):
        if mode not in ("hybrid", "rules"):
            raise ValueError("Choose hybrid or rules mode")
        if type(multi_pass) is not int or not 1 <= multi_pass <= 8:
            raise ValueError("multi_pass must be in 1..8")
        if type(max_retries) is not int or not 0 <= max_retries <= 5:
            raise ValueError("max_retries must be in 0..5")
        if type(think) is not bool:
            raise ValueError("think must be a boolean")
        limit = _MAX_BLOCK if mode == "hybrid" else _MAX_RULE_BLOCK
        if block_bytes is None:
            block_bytes = limit
        if type(block_bytes) is not int or not 1 <= block_bytes <= limit:
            raise ValueError("Invalid block budget")
        # An explicit argument wins; otherwise PII_SANITIZER_MODEL; otherwise DEFAULT_MODEL.
        model = local.resolve_model(model)
        if mode == "hybrid" and model not in local.approved_models():
            raise ValueError("Unapproved local model")
        if isinstance(terms, str):
            raise TypeError("Use a sequence of private terms")
        self._terms = tuple(terms)
        if any(
            not isinstance(v, str) or not v.strip() or "\n" in v or "\r" in v or TOKEN.search(v)
            for v in self._terms
        ):
            raise ValueError("Expected single-line private terms")
        self.model = model
        self.think = think
        self.multi_pass = multi_pass
        self.max_retries = max_retries
        self.mode = mode
        self.progress = progress
        self.block_bytes = block_bytes
        self._ner = detect.load_ner(ner_model) if ner_model else None
        self._mapping = Mapping()

    def save_mapping(self, path, key: bytes):
        """Explicitly export the private case map with a Fernet key."""
        self._mapping.save(path, key)

    def load_mapping(self, path, key: bytes):
        self._mapping = Mapping.load(path, key)

    def restore_text(self, text: str) -> str:
        """For trusted local use only. Never expose this to external agents."""
        return self._mapping.restore(text)

    def _scan_block(self, window, block):
        def report(pass_no, attempt):
            if self.progress:
                self.progress(
                    f"block {block}, pass {pass_no}/{self.multi_pass}, attempt {attempt}"
                )

        for index in range(self.multi_pass):
            yield from local.detect(
                window, self.model, index, self.max_retries, report, think=self.think
            )

    def _process(self, stream, out=None, include_text=True):
        counts = Counter()
        labels = Counter()
        chunks = completed = before = after = 0
        parts = [] if include_text else None
        pending = []
        ready = False
        for primary, overlap in _windows(stream, self.block_bytes):
            chunks += 1
            window = primary + overlap
            self._mapping.reserve(window)
            hits = pending + list(detect.rules(window))
            for term in self._terms:
                if term in window:
                    hits.extend(detect.literal_spans(window, term, "OTHER"))
            if self._ner is not None:
                hits.extend(detect.ner_spans(self._ner, window))
            if self.mode == "hybrid" and window.strip():
                if not ready:
                    local.preflight(self.model)
                    ready = True
                hits.extend(self._scan_block(window, chunks))
                completed += self.multi_pass
            hits.extend(self._mapping.repeat_hits(window, hits))
            edits, pending = _partition(window, len(primary), hits)
            output = []
            cursor = 0
            for hit in edits:
                token = self._mapping.token(hit.kind, primary[hit.start : hit.end])
                labels[token] += 1
                counts[TOKEN.fullmatch(token)[1]] += 1
                output.extend((primary[cursor : hit.start], token))
                cursor = hit.end
            output.append(primary[cursor:])
            clean = "".join(output)
            _verify(primary, clean, self._mapping)
            if out is not None:
                out.write(clean)
            if parts is not None:
                parts.append(clean)
            before += len(primary)
            after += len(clean)
        # A later record can identify an earlier literal as private. Verify the
        # complete staged document before publishing, including preloaded values.
        # File-only callers reuse the private output without retaining it in RAM.
        if out is not None:
            out.seek(0)
            self._mapping.verify_document(out)
        else:
            self._mapping.verify_document(parts)
        result = {
            "status": "ok",
            "mode": self.mode,
            "passes_completed": completed,
            "original_length": before,
            "redacted_length": after,
            "entities_found": [
                {"type": TOKEN.fullmatch(t)[1], "placeholder": t, "count": n}
                for t, n in labels.items()
            ],
            "stats": {
                "total_entities": sum(counts.values()),
                "by_type": dict(counts),
                "blocks": chunks,
                "ner": self._ner is not None,
            },
        }
        if parts is not None:
            result["redacted_text"] = "".join(parts)
        return result

    def sanitize_text(self, text: str) -> dict:
        if not isinstance(text, str):
            raise TypeError("Expected text")
        return self._process(io.StringIO(text, newline=""))

    def sanitize_file(self, input_path, output_path=None, *, include_text=True) -> dict:
        """Commit an output only after all blocks succeed. Set include_text=False for large files."""
        if not include_text and output_path is None:
            raise ValueError("An output file is required when omitting text")
        src = Path(input_path)
        with src.open("r", encoding="utf-8", newline="") as stream:
            if output_path is None:
                return self._process(stream)
            dst = Path(output_path)
            if dst.exists() and dst.samefile(src):
                raise SanitizationError("Input and output must be separate")
            with atomic_text(dst) as out:
                return self._process(stream, out, include_text)


def sanitize_text(text: str, multi_pass=3, model=None, **options) -> dict:
    return PIISanitizer(model, multi_pass=multi_pass, **options).sanitize_text(text)


def sanitize_file(input_path, output_path=None, *, include_text=True, **options) -> dict:
    return PIISanitizer(**options).sanitize_file(
        input_path, output_path, include_text=include_text
    )


def send_redacted(text, send, **options):
    """Pass only verified text to an application-provided callback."""
    result = sanitize_text(text, **options)
    return send(result["redacted_text"])


if __name__ == "__main__":
    from _pii_sanitizer.cli import main

    raise SystemExit(main())
