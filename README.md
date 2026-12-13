# pii-sanitizer

[![Tests](https://github.com/fanyadan/pii-sanitizer/actions/workflows/tests.yml/badge.svg)](https://github.com/fanyadan/pii-sanitizer/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12%20%7C%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Redact UTF-8 support tickets, configuration excerpts and Linux logs **before**
they enter a remote model's context. The Python core runs on Python 3.10+ with
the standard library. The default hybrid mode also requires a trusted local
Ollama service. No input is sent to an external model by the examples.

## Try it offline

Run from the project directory. These commands use synthetic input and require
no package installation or model.

```sh
python3 tests/verify.py
python3 -m examples.sample_usage
printf '%s\n' 'user=Li kernel=Linux host=blue peer=green' | python3 -m pii_sanitizer --mode rules
```

Expected output from the last command

```text
user=[USER_001] kernel=Linux host=[HOST_001] peer=[HOST_002]
```

## Modes and trust boundary

| Mode | What runs | Limit for one record |
| --- | --- | --- |
| `hybrid` (default) | Rules, optional spaCy, then three required local Ollama passes | 3,072 bytes |
| `rules` (explicit) | Rules and any explicitly configured local spaCy model | 65,536 bytes |

The budget counts the UTF-8 bytes of a JSON-escaped line including its line
ending. Windows overlap by one whole line. Very long, binary, invalid UTF-8 or
unsupported multiline secret inputs can be refused. Extract relevant text
locally from archives, packet captures and memory dumps before processing.
The mapping, counters and final verification index grow with the distinct
entities in a case. File-only processing rereads the private staged output
one record at a time.

Quote secrets when other fields share a line. The sanitizer masks an
unquoted secret through the end of its record, including spaces, comments
and any trailing fields. For example, `password: demo phrase remains`
becomes `password: [SECRET_001]`. Ambiguous quoted values, block scalars,
trailing backslashes and indented continuations after bare secrets can
block the whole document. This is a text filter. Use a format-aware
exporter when the output must remain valid configuration syntax.

Rules cover common emails, phone numbers, identity and banking formats, Linux
user and host fields, syslog hosts, NFS servers, IPv4, IPv6, MACs, UUIDs and
some credential formats. Free-form descriptions, encoded data and indirect
identifiers can be missed. Use `--terms-file` with one private, case-sensitive
literal per line to add known customer or project names. ASCII word boundaries
protect `Li` inside `Linux`. The examples in `tests/verify.py` include deliberate
contextual challenges.

**Review output locally before disclosure.** A successful result means the
configured passes and integrity checks finished. It cannot establish absence
of PII or regulatory compliance. Rules can miss data and models can follow
malicious text. The program assumes a trusted machine, trusted pipeline code
and a trusted local model service. Local tools cannot undo a disclosure if a
remote agent has already read the source or tool arguments.

## Hybrid setup

Install Ollama locally and pull `gemma4:26b` before handling any sensitive
files. Configure the daemon for [local-only operation](https://docs.ollama.com/faq)
with `OLLAMA_NO_CLOUD=1` and restart it. On macOS, set the variable for the
Ollama application itself. For sensitive deployments, enforce outbound network
restrictions independently. The client cannot enforce the daemon's own
network behavior.

```sh
ollama pull gemma4:26b
python3 -m pii_sanitizer --progress --stats /path/to/input.log -o /path/to/output.log
```

The client pins `127.0.0.1:11434`, ignores HTTP proxies, refuses redirects and
rejects conflicting `OLLAMA_HOST` settings. A preflight checks `/api/show` for
model metadata and rejects remote aliases before the first input is sent.
Allowed tags are `gemma4:26b`, `gemma4:e2b` and `gemma4:e4b`. Only use models
installed from trusted sources. The client requests a 16,384-token context,
4,096 generated tokens, `think=false` and an [entity schema](https://docs.ollama.com/capabilities/structured-outputs).
An unavailable service, an incomplete response, invented evidence or a
required pass failing after retries blocks publication. The model supplies
literal evidence. Python resolves offsets and applies replacements.

The model is never hard-coded at the call sites. It resolves in this order:

1. the `model=` argument, or `--model` on the command line
2. `PII_SANITIZER_MODEL`
3. `local.DEFAULT_MODEL` (`gemma4:26b`), also settable per process with
   `pii_sanitizer.set_default_model(...)`

Selection does not widen the allowlist. A tag outside the reviewed set is
rejected even when the environment selects it, so pointing one variable at a
cloud alias fails closed. To use another reviewed tag, list it in
`PII_SANITIZER_ALLOW_MODELS` (comma separated) or edit `LOCAL_MODELS`. Keep that
a deliberate operator decision on the trusted host.

Reasoning is off by default. Pass `--think` (or `think=True`) to enable it.
The generated-token budget rises from 4,096 to 8,192. Measure the effect on
recall, false positives and latency for the chosen model and input.

`--passes` accepts 1–8. The three rotating prompts emphasize identity, context
and infrastructure. `--max-retries` accepts 0–5 additional attempts per chat
pass, default 1. There is no fallback to rules on inference failure. Progress
and aggregate stats go to stderr. The CLI exits with status 2 on a blocked
operation. Check the exit code before reading the destination. A failed run
leaves any earlier file in place. Use `-o` for atomic replacement since ordinary
shell redirection truncates a file before starting the command.

## Python and agent integration

Use one `PIISanitizer` sequentially per case for stable labels across nodes.
Discard the instance at the end of the case. The convenience functions create
a fresh instance per call.

```python
from pii_sanitizer import PIISanitizer, SanitizationError

case = PIISanitizer(mode="rules", terms=["Customer Example"])
log = "host=db1 peer=db2 NFS: server 192.0.2.80 not responding"
try:
    report = case.sanitize_text(log)
except SanitizationError:
    raise SystemExit("Do not forward this case") from None

print(report["redacted_text"])
print(report["stats"])
assert case.restore_text(report["redacted_text"]) == log
```

`sanitize_text(text, multi_pass=3, model=None, think=False, max_retries=1)` and
`sanitize_file(src, dst, include_text=False)` are available at module level.
File output uses a private temporary file and atomic replacement. Set
`include_text=False` with an output path to avoid retaining the full result.
The CLI buffers stdout until verification completes. No generated filename,
prompt or original-value list is included in the result.

The public result contains `status`, `mode`, lengths, aggregate `stats`,
`passes_completed` across blocks, and `entities_found` with only `type`,
`placeholder` and `count` per label. Each block must round-trip exactly and
pass residual pattern checks. A final scan checks every staged record against
the complete case map, including values learned in later blocks and earlier
files. A complete known literal outside placeholders blocks publication.
For example, a bare `retry DemoCanary42` can block a document containing
`password=DemoCanary42` thousands of lines later. Add the value to a private
`--terms-file` and rerun to redact all literal occurrences.

The mapping is private in process memory. The same literal receives the same
label. Unknown tokens are rejected on restore. Reusing literal placeholder
strings across separate documents can cause a conflict, which blocks output.
Separate calls cannot recall earlier output. If multiple files will be
shared together, hold them locally and check each against the completed map
before release. The MCP adapter performs this final check across its entire
batch before exposing the tool.

For a local integration, `send_redacted(text, callback)` calls the supplied
callback only after the checks and passes just the cleaned string. Add
human review or a policy decision in the callback before any external send.
Use approved destinations. No forwarding service is started automatically.

## Optional integrations

Use a virtual environment. Install only the extras you need.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[vault,ner,http,mcp,test]'
```

### Local NER

Pass `--ner-model /path/to/trusted/spacy/pipeline` or set `ner_model` in
Python. Supply a preinstalled pipeline appropriate for the input language.
It must populate named entities. No model is downloaded during detection.

### Reversible case map

Install the `vault` extra. Store the generated key separately from the encrypted
mapping and keep both private. Example using a local private key directory

```sh
mkdir -p "$HOME/.config/pii-sanitizer"
key="$HOME/.config/pii-sanitizer/case42.key"
pii-sanitizer --generate-key "$key"
pii-sanitizer --map case42.vault --key-file "$key" node1.log -o node1.clean
pii-sanitizer --map case42.vault --key-file "$key" node2.log -o node2.clean
pii-sanitizer --restore --map case42.vault --key-file "$key" node1.clean -o node1.restored
```

Use a new key and map per case. The key file is created exclusively with mode
0600. Fernet authenticates and encrypts the mapping. Serialize updates to a
shared map. The map and output are separate atomic files. Restoration works
offline and ignores model approval settings. Only restore trusted
local documents. Never restore arbitrary model-generated text automatically
since it can contain guessed tokens. Keep restored data out of agent logs.

### HTTP and MCP

The `http` extra provides `pii-sanitizer-http` on `127.0.0.1:8765`. Set
`PII_API_TOKEN` to a private random ASCII token of at least 32 characters in
the server environment. POST UTF-8 `text/plain` to `/v1/sanitize` with
`Authorization: Bearer <token>`. Use a local client, avoid request-body logging
and do not expose the service through a proxy. Each request uses a new case.
The service rejects requests with an Origin header.

The `mcp` extra provides `pii-sanitizer-mcp /local/a.log /local/b.log` over
stdio. Only pass files approved for release after sanitization. The operator
selects files at startup. The server sanitizes them before exposing a single
`read_sanitized` tool with aliases `case1`, `case2`, and so on. It does not
accept arbitrary file paths from the model. Both adapters cap each input at
256 KiB, use hybrid mode by default and have no restore endpoint.

For Hermes, clone the complete directory into `~/.hermes/skills/pii-sanitizer`
and follow [SKILL.md](SKILL.md). Installing just the Markdown file omits the
Python implementation. A host with direct access to raw files must enforce
its own access controls before calling a remote model.

## Tests

Run the offline tests and the dependency-free benchmark from the checkout.
GitHub Actions checks Python 3.10, 3.12 and 3.13 and saves each rules report
as JSON. Python 3.12 also exercises the optional adapters and spaCy.

```sh
python3 tests/verify.py --suite full
python3 tests/verify.py --suite smoke
python -m pytest -q -m "not live"
```

The full suite contains the 25 original records plus 24 variations of each of
24 templates. Its 601 synthetic records cover Linux diagnostics, credentials,
contact details, bilingual text and 104 negative controls. The smoke suite
retains the original 25 records and eight controls for direct comparisons.
Rules mode defaults to full. Hybrid mode defaults to smoke to limit local
inference time. Optional dependencies are skipped when absent.

Use a trusted local daemon and an installed, approved model for live runs.
The comparison warms each configuration once and evaluates the same
records independently with reasoning off and then on. Use `--think` for a
single reasoning run or change `--passes` to test the production pass count.

```sh
PII_SANITIZER_MODEL=gemma4:e2b PII_TEST_LIVE=1 python -m pytest -q -m live
python tests/verify.py --mode hybrid --model gemma4:e2b --suite smoke --passes 1 --compare-think
```

Reports contain aggregate exact-span scores, changed controls, blocked
documents and elapsed time. Per-record latency includes preflight, inference,
retries and verification. A blocked record contributes no predictions and
all its labeled spans count as misses. The benchmark prints JSON and exits
with status 2 if any measured record was blocked. Inspect the blocked count
before interpreting recall. A blocked record releases no document.

These template-based results describe this corpus only. Evaluate on
independently labeled samples representative of your workflow before sharing.

### Measured results

One CPU run used Python 3.12.16 on Linux, nine virtual CPUs, Ollama 0.40.22
and `gemma4:e2b` (Ollama ID `b37049369adf`). Both hybrid runs used **one
pass** and no spaCy. The ordinary hybrid default remains three passes. The
25-record suite has 32 labeled spans and eight controls.

| Smoke suite | TP | FP | FN | Precision | Recall | Blocked | Changed controls | Total time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules | 28 | 0 | 4 | 100% | 87.50% | 0 | 0 | 0.006 s |
| Gemma 4 E2B hybrid, reasoning off | 30 | 1 | 2 | 96.77% | 93.75% | 0 | 0 | 40.59 s |
| Gemma 4 E2B hybrid, reasoning on | 26 | 7 | 6 | 78.79% | 81.25% | 1 | 1 | 559.03 s |

Reasoning took about 13.8 times as long in this run. One document was
blocked with reasoning enabled, so the comparison exited with status 2.
The model can vary across runs. Repeat the comparison for your own hardware,
model and pass count before choosing settings.

On the separate **601-record full suite**, rules found 892 of 968 labeled
spans (92.15% recall), with zero false positives, zero blocked documents
and all 104 controls unchanged. The full suite has a different mix of
examples. Compare configurations on the same suite.

## License

[MIT](LICENSE)
