---
name: pii-sanitizer
description: Redact sensitive details in local UTF-8 support tickets, Linux logs, and configuration snippets before sharing them with AI tools. Use for PII, credentials, private infrastructure and case-specific identifiers.
---

# PII Sanitizer

Keep original data on the trusted host. Use the complete checkout with
`pii_sanitizer.py` and `_pii_sanitizer/`. Work from the skill directory with
Python 3.10 or later. Resolve input and output paths locally.

1. Run the sanitizer against a local path before any remote model reads the
   input. Avoid printing the source, pasting it in tool arguments or returning
   mapping files. If the source already reached a remote conversation, explain
   that prior exposure cannot be undone.
2. Use the default hybrid mode with an approved local Ollama installation.
   Enable progress on long runs. Use absolute paths in this example.

   ```sh
   python3 -m pii_sanitizer --progress --stats "$input" -o "$output"
   ```

   The model resolves from `--model`, then `PII_SANITIZER_MODEL`, then
   `gemma4:26b`. Selecting a tag never approves it; adding one to
   `PII_SANITIZER_ALLOW_MODELS` is an operator decision, not something to do
   while handling a case. Add `--think` only when higher recall is worth the
   extra tokens.

3. Stop on any nonzero exit. Never forward a stale file or the original
   input. Report the generic failure and fix the local setup. Only use
   `--mode rules` when explicitly selected. It may miss names and context.
4. For known private names, supply a protected `--terms-file` with one term
   per line. Use the same protected map for related files when available.
   Never expose the key, the map or restored text to the agent.
5. Keep the cleaned text local until approved for sharing. Explain that
   successful checks cannot prove that all identifiers were removed.
   Preserve node relationships, timestamps and kernel symbols during review.

Run `python3 tests/verify.py` for a synthetic offline check. See README.md for
model setup, size limits, streaming, encrypted case maps and optional adapters.
