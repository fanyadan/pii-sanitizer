"""Private file or stdin processing. Only release output on complete success."""

import argparse
import io
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

from . import SanitizationError
from .local import DEFAULT_MODEL, approved_models, resolve_model
from .storage import atomic_text


def options(parser):
    parser.add_argument("--mode", choices=("rules", "hybrid"), default="hybrid")
    parser.add_argument(
        "--model",
        help=(
            "Approved local model tag "
            f"(default: $PII_SANITIZER_MODEL or {DEFAULT_MODEL})"
        ),
    )
    parser.add_argument("--passes", type=int, default=3, dest="multi_pass")
    parser.add_argument("--max-retries", type=int, default=1)
    parser.add_argument("--ner-model", help="Installed local spaCy model or directory")
    parser.add_argument(
        "--think",
        action="store_true",
        help="Enable model reasoning tokens for higher recall at higher cost",
    )


def _check_paths(paths):
    seen = []
    for path in paths:
        if path is None:
            continue
        for other in seen:
            if path.resolve() == other.resolve() or (
                path.exists() and other.exists() and path.samefile(other)
            ):
                raise SanitizationError("Choose distinct paths")
        seen.append(path)


def _key(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise SanitizationError("Use a private key file with mode 0600")
    return path.read_bytes().strip()


def _run(args):
    from pii_sanitizer import PIISanitizer

    if args.generate_key:
        from cryptography.fernet import Fernet

        with open(
            args.generate_key,
            "xb",
            opener=lambda path, flags: os.open(path, flags, stat.S_IRUSR | stat.S_IWUSR),
        ) as stream:
            stream.write(Fernet.generate_key())
        return
    # Resolve here so an unapproved tag is reported plainly, before any request.
    model = resolve_model(args.model)
    if args.mode == "hybrid" and model not in approved_models():
        raise SanitizationError("Unapproved local model")
    _check_paths((args.input, args.output, args.map, args.key_file, args.terms_file))
    if bool(args.map) != bool(args.key_file):
        raise SanitizationError("Both --map and --key-file are required")
    key = _key(args.key_file) if args.map else None
    if args.restore:
        if not (args.map and args.input and args.output):
            raise SanitizationError("Restore requires private map, input and output files")
        case = PIISanitizer(mode="rules")
        case.load_mapping(args.map, key)
        with args.input.open(encoding="utf-8", newline="") as src, atomic_text(args.output) as dst:
            for line in src:
                dst.write(case.restore_text(line))
        return
    terms = ()
    if args.terms_file:
        terms = [
            v.strip()
            for v in args.terms_file.read_text(encoding="utf-8").splitlines()
            if v.strip()
        ]
    case = PIISanitizer(
        terms=terms,
        mode=args.mode,
        model=model,
        multi_pass=args.multi_pass,
        max_retries=args.max_retries,
        ner_model=args.ner_model,
        think=args.think,
        progress=(lambda msg: print(msg, file=sys.stderr, flush=True)) if args.progress else None,
    )
    if args.map and args.map.exists():
        case.load_mapping(args.map, key)
    source = (
        args.input.open(encoding="utf-8", newline="")
        if args.input
        else io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", newline="")
    )
    target = (
        atomic_text(args.output)
        if args.output
        else tempfile.SpooledTemporaryFile(  # noqa: SIM115 - managed below
            max_size=1024 * 1024, mode="w+", encoding="utf-8", newline=""
        )
    )
    with source, target as output:
        result = case._process(source, output, include_text=False)
        if args.map:
            case.save_mapping(args.map, key)
        if not args.output:
            output.seek(0)
            shutil.copyfileobj(output, sys.stdout)
    if args.stats:
        print(json.dumps(result["stats"]), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options(parser)
    parser.add_argument("input", type=Path, nargs="?", help="Local UTF-8 file (default stdin)")
    parser.add_argument("-o", "--output", type=Path, help="Write atomically (default stdout)")
    parser.add_argument("--progress", action="store_true")
    parser.add_argument(
        "--terms-file", type=Path, help="Extra case-specific literals, one per line"
    )
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--map", type=Path, help="Load or save an encrypted case mapping")
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--generate-key", type=Path, help="Create a private key and exit")
    parser.add_argument("--restore", action="store_true", help="Restore a trusted file locally")
    args = parser.parse_args()
    try:
        _run(args)
    except SanitizationError as exc:
        print(f"Blocked: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, ImportError):
        print(
            "Blocked: check local files, UTF-8, options and optional dependencies", file=sys.stderr
        )
        return 2
    return 0
