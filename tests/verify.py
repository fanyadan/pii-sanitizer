#!/usr/bin/env python3
"""Exact-span diagnostics on synthetic records. No model calls unless requested."""

import argparse
import json
import math
import re
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _pii_sanitizer.detect import TOKEN
from pii_sanitizer import PIISanitizer, SanitizationError, resolve_model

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


def full_corpus():
    """Keep the original cases and vary log structure, field syntax and language."""
    yield from SAMPLES
    for i in range(1, 25):
        host = f"db-{i:02}-prod"
        peer = f"storage{i}.site.example"
        address = f"192.0.2.{i}"
        user = f"operator{i}"
        # Values and expected boundaries are independent of the recognizers.
        yield from (
            f"Dec {i:2} 08:42:06 {{{host}}} kernel: NFS: server {{{peer}}} not responding",
            f"2026-02-{i:02}T04:33:55Z {{{host}}} rpcbind: peer={{{address}}} port=111",
            f"sshd[{1000 + i}]: login={{{user}}} ip={{{address}}} port 22",
            f"IP {{{address}}}.48001 > {{198.51.100.{i}}}.2049: Flags [S]",
            f"route {{2001:db8:{i:x}::1}}/64 via {{fe80::{i:x}}}%eth0",
            f"inet {{{address}}}/24 ether {{02:00:00:00:01:{i:02x}}}",
            f"host={{{host}}} src_host={{{peer}}} retry on {{{host}}}",
            f"{{{user}}}@{{{host}}}:/home/{{{user}}}/supportconfig",
            f"UUID={{cab00000-bbbb-4ccc-8ddd-{i:012d}}} Serial Number: {{LAB-{i:04}}}",
            f"node={{{host}}} kubelet: dial tcp {{{address}}}:6443: i/o timeout",
            f"password: {{demo phrase {i} with spaces}}\nport: 443",
            f"api_key='{{demo key {i}}}' user={{{user}}}",
            f"Authorization: Bearer {{synthetic-token-{i:04}}}",
            f"Cookie: {{uid={i}; session=example-{i:02}}}",
            f"postgres://{{test{i}:dummy}}@{{{peer}}}:5432/db",
            f"From {{lab+{i}@example.org}} tel {{+1 (202) 555-01{i:02}}}",
            f"姓名：{{测试员{i}}}，工号={{TEST-{i:03}}}，邮箱={{demo{i}@example.org}}",
            f"MRN: {{TEST-{i:04}}} policy_id={{TEST-POL-{i}}}",
            f"Project {{Orchard {i}}} belongs to {{Test Tenant {i}}}.",
            f"请联系{{测试员{i}}}核对维护窗口。",
            f"Linux version 6.4.0-150600.23.{i}-default #1 SMP",
            f"RIP: 0010:mempool_free+0x{i:x}/0xf0 [driver]",
            f"systemd[1]: Started user@{1000 + i}.service",
            f"CPU: {i} PID: {4000 + i} Comm: kworker/{i}:1 Tainted: G",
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


def benchmark(samples=SAMPLES, **options):
    tp = fp = fn = controls = changed = blocked = blocked_controls = 0
    durations = []
    started = time.perf_counter()
    for sample in samples:
        text, gold = annotated(sample)
        controls += int(not gold)
        start = time.perf_counter()
        case = PIISanitizer(**options)
        try:
            clean = case.sanitize_text(text)["redacted_text"]
        except SanitizationError:
            # A blocked document has no usable predictions. Include its gold
            # spans in the recall denominator and report the failure separately.
            blocked += 1
            blocked_controls += int(not gold)
            fn += len(gold)
            continue
        finally:
            durations.append(time.perf_counter() - start)
        if case.restore_text(clean) != text:
            raise SanitizationError("Round trip failed")
        actual = predicted(case, clean)
        tp += len(actual & gold)
        fp += len(actual - gold)
        fn += len(gold - actual)
        if not gold:
            changed += int(text != clean)
    return {
        "samples": len(durations),
        "blocked": blocked,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(tp / max(1, tp + fp), 4),
        "recall": round(tp / max(1, tp + fn), 4),
        "controls": controls,
        "changed_controls": changed,
        "blocked_controls": blocked_controls,
        "seconds": round(time.perf_counter() - started, 3),
        "median_ms": round(statistics.median(durations) * 1000, 3),
        "p95_ms": round(sorted(durations)[math.ceil(0.95 * len(durations)) - 1] * 1000, 3),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["rules", "hybrid"], default="rules")
    parser.add_argument("--suite", choices=["smoke", "full"])
    parser.add_argument("--passes", type=int, choices=range(1, 9), default=3)
    parser.add_argument("--ner-model")
    parser.add_argument("--model")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--think", action="store_true")
    group.add_argument("--compare-think", action="store_true")
    opts = parser.parse_args(argv)
    hybrid = opts.mode == "hybrid"
    if not hybrid and (opts.model or opts.think or opts.compare_think):
        parser.error("Model options require --mode hybrid")
    suite = opts.suite or ("smoke" if hybrid else "full")
    samples = SAMPLES if suite == "smoke" else tuple(full_corpus())
    case = PIISanitizer(mode="rules")
    safe = case.sanitize_text("user=Li kernel=Linux token=sample-only")
    if safe["redacted_text"] != "user=[USER_001] kernel=Linux token=[SECRET_001]":
        raise SystemExit("Offline smoke test failed")
    options = {
        "mode": opts.mode,
        "multi_pass": opts.passes,
        "ner_model": opts.ner_model,
        "model": resolve_model(opts.model) if hybrid else None,
    }
    reports = []
    for think in [False, True] if opts.compare_think else [opts.think]:
        if hybrid:
            # Warm both configurations before timing and stop on a missing daemon.
            PIISanitizer(**options, think=think).sanitize_text("Linux kernel started.")
        results = benchmark(samples, **options, think=think)
        reports.append(
            {
                "mode": opts.mode,
                "model": options["model"],
                "passes": opts.passes if hybrid else 0,
                "think": think,
                "ner": bool(opts.ner_model),
                "suite": suite,
                **results,
            }
        )
    print(json.dumps(reports if opts.compare_think else reports[0], indent=2))
    return 2 if any(r["blocked"] for r in reports) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (SanitizationError, ValueError):
        sys.exit("Benchmark unavailable. Check the local model, settings and evidence.")
