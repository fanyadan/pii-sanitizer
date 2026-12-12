#!/usr/bin/env python3
"""Offline smoke test plus a tiny synthetic, exact-span benchmark."""

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _pii_sanitizer.detect import TOKEN
from pii_sanitizer import PIISanitizer, SanitizationError

# Braces mark sensitive substrings. Contextual examples probe the limits of rules.
SAMPLES = (
    "Jan  3 20:31:07 {db-prod-01} kernel: NFS: server {192.0.2.80} not responding",
    "Jan  3 20:31:13 {db-prod-02} kernel: NFS: server {192.0.2.80} OK",
    "host={storage-03} peer={rack2.internal.example} port=2049",
    "From /home/{test-user}/logs to /Users/{test-user}/Downloads",
    "sshd: login={alice} ip={203.0.113.17} mac={02:11:22:33:44:55}",
    "route {2001:db8:a::42}/64 via {fe80::1}%eth0",
    "Serial Number: {SYNTH1234} UUID={beef0000-1111-4222-8333-aabbccddeeff}",
    "Contact {qa+case17@example.org}, tel {+1 (202) 555-0128}",
    "客户联络方式为{13800138000}，员工工号={FAKE-001}",
    "SSN {111-22-3333}, card {4111 1111 1111 1111}",
    "password='{example with spaces}' api_key={dummy-demo-value}",
    "Authorization: Bearer {this-is-a-test-value}",
    "postgres://{operator:dummy}@{db.example.org}:5432/db",
    "MRN: {TEST-0042} policy_id={POL-001}",
    "The customer {Ada Example} works for {Northwind Testing}.",
    "请联系项目负责人{王小明}确认维护窗口。",
    "Our internal project is named {Blue Orchard}.",
    "Linux 6.4.0-150600.23.22-default #1 SMP",
    "RIP: 0010:mempool_free+0x23/0xf0 [driver]",
    "BUG: soft lockup - CPU#3 stuck for 26s! [kworker/3:1:274]",
    "systemd[1]: Started user@1000.service",
    "2026-01-07 03:04:05 INFO pages=65536 free=8GiB",
    "net.ipv4.tcp_rmem = 4096 131072 6291456",
    "01:00.0 Ethernet controller: Mellanox Technologies",
    "nfs4_proc_getattr+0x11/0xc0 [nfsv4]",
)


def annotated(sample):
    source, gold = "", set()
    for piece in re.split(r"(\{[^{}]+\})", sample):
        if piece.startswith("{"):
            piece = piece[1:-1]
            gold.add((len(source), len(source) + len(piece)))
        source += piece
    return source, gold


def predicted(case, clean):
    hits = set()
    source_pos = cursor = 0
    for token in TOKEN.finditer(clean):
        source_pos += token.start() - cursor
        value = case.restore_text(token[0])
        hits.add((source_pos, source_pos + len(value)))
        source_pos += len(value)
        cursor = token.end()
    return hits


def benchmark(**options):
    tp = fp = fn = controls = changed = 0
    started = time.perf_counter()
    for sample in SAMPLES:
        text, gold = annotated(sample)
        case = PIISanitizer(**options)
        clean = case.sanitize_text(text)["redacted_text"]
        if case.restore_text(clean) != text:
            raise SanitizationError("Round trip failed")
        actual = predicted(case, clean)
        tp += len(actual & gold)
        fp += len(actual - gold)
        fn += len(gold - actual)
        if not gold:
            controls += 1
            changed += int(text != clean)
    return {
        "samples": len(SAMPLES),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(tp / max(1, tp + fp), 4),
        "recall": round(tp / max(1, tp + fn), 4),
        "controls": controls,
        "changed_controls": changed,
        "seconds": round(time.perf_counter() - started, 3),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["rules", "hybrid"], default="rules")
    parser.add_argument("--passes", type=int, default=3)
    parser.add_argument("--ner-model")
    opts = parser.parse_args()
    case = PIISanitizer(mode="rules")
    safe = case.sanitize_text("user=Li kernel=Linux token=sample-only")
    if safe["redacted_text"] != "user=[USER_001] kernel=Linux token=[SECRET_001]":
        raise SystemExit("Offline smoke test failed")
    results = benchmark(mode=opts.mode, multi_pass=opts.passes, ner_model=opts.ner_model)
    print(json.dumps({"mode": opts.mode, **results}, indent=2))
    print("Synthetic exact-span diagnostics only. Review false negatives before sharing data.")


if __name__ == "__main__":
    main()
