"""Per-case pseudonyms and optional local, authenticated mapping storage."""

import json
import os
import re
import tempfile
from collections import Counter, deque
from contextlib import contextmanager
from pathlib import Path

from . import SanitizationError
from .detect import TOKEN, Span, secret_fragments

# An ASCII word is indivisible, just as in detect.literal_spans. Punctuation
# and non-ASCII characters are individual units so "李明" can match "请李明确认".
_UNIT = re.compile(r"[A-Za-z0-9_]+|[^A-Za-z0-9_]")


class _KnownValues:
    """Aho-Corasick over literal units. Scan once even for a large case map."""

    def __init__(self, values):
        self.edges = [{}]
        self.terminal = set()
        for value in values:
            state = 0
            for unit in _UNIT.findall(value):
                if unit not in self.edges[state]:
                    self.edges[state][unit] = len(self.edges)
                    self.edges.append({})
                state = self.edges[state][unit]
            self.terminal.add(state)

        # On a mismatch, retain the longest suffix that is also a prefix.
        self.failure = [0] * len(self.edges)
        queue = deque(self.edges[0].values())
        while queue:
            state = queue.popleft()
            for unit, child in self.edges[state].items():
                suffix = self.advance(self.failure[state], unit)
                self.failure[child] = suffix
                if suffix in self.terminal:
                    self.terminal.add(child)
                queue.append(child)

    def advance(self, state, unit):
        while state and unit not in self.edges[state]:
            state = self.failure[state]
        return self.edges[state].get(unit, 0)

    def verify(self, records):
        for record in records:
            state = 0
            # NUL cannot occur in an input record or an imported value.
            for match in _UNIT.finditer(TOKEN.sub("\x00", record)):
                state = self.advance(state, match[0])
                if state in self.terminal:
                    raise SanitizationError("A known value remains in the output")


@contextmanager
def atomic_text(path):
    """Keep a private temporary file in the destination directory until success."""
    path = Path(path)
    if path.is_symlink():
        raise SanitizationError("Refusing a symbolic link as output")
    with tempfile.NamedTemporaryFile(
        mode="w+", dir=path.parent, encoding="utf-8", newline="", delete=False
    ) as stream:
        tmp = Path(stream.name)
        try:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


class Mapping:
    def __init__(self):
        self._labels = {}
        self._values = {}
        self._indices = Counter()
        self._reserved = set()

    def reserve(self, text: str):
        for match in TOKEN.finditer(text):
            if match[0] in self._values:
                raise SanitizationError("Input contains a conflicting pseudonym")
            self._reserved.add(match[0])

    def repeat_hits(self, text: str, hits: list[Span]) -> list[Span]:
        """Recognize previously labeled single words without scanning the whole case map."""
        kinds = {"HOST", "USER", "NAME", "PROJECT", "ORGANIZATION"}
        current = {text[h.start : h.end]: h.kind for h in hits if h.kind in kinds}
        extra = []
        for match in re.finditer(r"[A-Za-z0-9_-]+", text):
            value = match[0]
            if len(value) < 2 or value.isdecimal():
                continue
            label = self._labels.get(value)
            kind = TOKEN.fullmatch(label)[1] if label else current.get(value)
            if kind in kinds:
                extra.append(Span(*match.span(), kind))
        return extra

    def _verification_values(self):
        for value, token in self._labels.items():
            yield value
            if token.startswith(("[SECRET_", "[PASSWORD_", "[API_KEY_", "[TOKEN_")):
                for fragment in secret_fragments(value):
                    if fragment and fragment != value:
                        yield fragment

    def verify_document(self, records):
        """Only call after learning all values. Records must end on line boundaries."""
        if self._labels:
            _KnownValues(self._verification_values()).verify(records)

    def token(self, kind: str, value: str) -> str:
        if value not in self._labels:
            while True:
                self._indices[kind] += 1
                token = f"[{kind}_{self._indices[kind]:03d}]"
                if token not in self._reserved and token not in self._values:
                    break
            self._labels[value] = token
            self._values[token] = value
        return self._labels[value]

    def restore(self, text: str) -> str:
        def lookup(match):
            key = match[0]
            if key in self._reserved:
                return key
            if key not in self._values:
                raise SanitizationError("Unknown pseudonym")
            return self._values[key]

        return TOKEN.sub(lookup, text)

    def save(self, path, key: bytes):
        try:
            from cryptography.fernet import Fernet

            data = json.dumps(
                {"v": 1, "values": self._values, "reserved": sorted(self._reserved)}
            ).encode()
            payload = Fernet(key).encrypt(data).decode("ascii")
        except (ImportError, TypeError, ValueError):
            raise SanitizationError("Mapping encryption unavailable or invalid key") from None
        with atomic_text(path) as stream:
            stream.write(payload)

    @classmethod
    def load(cls, path, key: bytes):
        result = cls()
        try:
            from cryptography.fernet import Fernet

            data = json.loads(Fernet(key).decrypt(Path(path).read_bytes()))
            if data["v"] != 1:
                raise ValueError
            result._reserved.update(data["reserved"])
            for token, value in data["values"].items():
                match = TOKEN.fullmatch(token)
                if (
                    not match
                    or not isinstance(value, str)
                    or not value
                    or re.search(r"[\x00\r\n]", value)
                    or token in result._reserved
                ):
                    raise ValueError
                result._values[token] = value
                result._labels[value] = token
                kind = match[1]
                result._indices[kind] = max(int(match[2]), result._indices[kind])
        except Exception:  # noqa: BLE001 - library errors may contain decrypted data
            # Do not disclose decrypted strings, filenames, or cryptographic errors.
            raise SanitizationError("Cannot authenticate or read mapping") from None
        return result
