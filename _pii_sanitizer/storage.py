"""Per-case pseudonyms and optional local, authenticated mapping storage."""

import json
import os
import re
import tempfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from . import SanitizationError
from .detect import TOKEN, Span


@contextmanager
def atomic_text(path):
    """Keep a private temporary file in the destination directory until success."""
    path = Path(path)
    if path.is_symlink():
        raise SanitizationError("Refusing a symbolic link as output")
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, encoding="utf-8", newline="", delete=False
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
