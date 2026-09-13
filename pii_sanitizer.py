#!/usr/bin/env python3
"""
pii-sanitizer: High-accuracy PII redaction using a local Ollama LLM
with multi-pass strategy for maximum detection accuracy.

The model is never hard-coded at the call sites. It resolves, in order:
1. the ``model=`` argument passed to ``sanitize_text``/``sanitize_file``
2. the ``PII_SANITIZER_MODEL`` environment variable
3. ``DEFAULT_MODEL`` (also settable at runtime via ``set_default_model``)
"""

import json
import os
import re
import ollama
from typing import Any

#: Fallback model used when neither an explicit argument nor the
#: PII_SANITIZER_MODEL environment variable supplies one.
DEFAULT_MODEL = "qwen3.8:27b"

def set_default_model(model: str) -> None:
    """Change the process-wide default model at runtime."""
    global DEFAULT_MODEL
    DEFAULT_MODEL = model

def resolve_model(model: str | None = None) -> str:
    """Resolve the model to use: argument > env var > DEFAULT_MODEL."""
    return model or os.environ.get("PII_SANITIZER_MODEL") or DEFAULT_MODEL

FEW_SHOT_EXAMPLES = """
Example 1:
Input: "Employee ID: EMP-88291, Name: Maria Santos, Salary: $92,500, SSN: 234-56-7890, Bank Account: BR56 1234 5678 9012"
Output: {
  "redacted_text": "Employee ID: [EMPLOYEE_ID], Name: [NAME], Salary: [SALARY], SSN: [SSN], Bank Account: [BANK_ACCOUNT]",
  "entities_found": [
    {"type": "EMPLOYEE_ID", "original_value": "EMP-88291"},
    {"type": "NAME", "original_value": "Maria Santos"},
    {"type": "SALARY", "original_value": "$92,500"},
    {"type": "SSN", "original_value": "234-56-7890"},
    {"type": "BANK_ACCOUNT", "original_value": "BR56 1234 5678 9012"}
  ]
}
"""

SYSTEM_PROMPT = """You are a high-recall PII and sensitive-document redaction engine. Your ONLY task is to locate every personal, financial, identifying, linkable, confidential, or re-identifying value and replace it with a precise placeholder.

Detect globally and across languages, including Chinese documents:
- People: names, aliases, signatures, initials, titles, honorifics, usernames, employee/operator names.
- Government and identity: national IDs, SSN, passports, driver licenses, visas, tax IDs, resident/household IDs, document and certificate numbers.
- Contact/location: phone and fax numbers, emails, postal and residential addresses, postcodes, GPS coordinates.
- Financial and transaction data: bank/card/account/IBAN numbers, bank and branch names when tied to a transaction, account-holder and payer/payee names, balances, salaries, prices and transaction amounts, currencies, payment details, routing/SWIFT/BIC codes.
- Financial-document identifiers: receipt/invoice/order/transaction/reference/serial/customer/merchant/teller/batch/voucher numbers, timestamps, dates, QR/barcode payload text, verification codes, purpose/remarks/memos that can identify a person or transaction.
- Healthcare and medical data: patient names/IDs, age, date of birth, sex/gender, diagnoses, symptoms, measurements, test/imaging findings, medications, procedures, treatment plans, appointment/admission/discharge dates, provider/facility names, insurance details, and any other values from a private medical record. Treat age + sex/gender and clinical findings as sensitive even when direct identifiers are absent.
- Insurance, legal, employment, education, telecom and government identifiers, records, case numbers, policy/claim numbers, credentials and access tokens.
- Digital identifiers: IP/MAC addresses, device IDs, cookie/session IDs, URLs containing identifiers, API keys, authentication secrets.
- Organizations when they identify an employer, customer, payer/payee, account owner, counterparty, school, care provider, or otherwise enable re-identification.
- Any quasi-identifier or rare combination that could identify a person, account, transaction, or private record when combined with other fields.

Output ONLY a single valid JSON object:
{
  "redacted_text": "...",
  "entities_found": [{"type": "...", "original_value": "..."}]
}

Rules:
- Maximize recall and be extremely conservative: when in doubt, redact.
- Inspect every line, label/value pair, header, footer, and repeated field; do not stop after finding obvious entities.
- Return exact original substrings so they can be located and irreversibly removed from the source document.
- Include dates, times, amounts, account/reference numbers, names, banks/companies, addresses, and free-text remarks in private financial documents.
- Use specific placeholders such as [NAME], [ADDRESS], [PHONE], [BANK_ACCOUNT], [TRANSACTION_ID], [AMOUNT], [DATE], [TIME], [TAX_ID], [COMPANY_NAME], [REMARKS].
- Never leave original sensitive data in redacted_text.
- If text has no PII or sensitive/linkable data, return the original text with an empty list.
"""

def _call_llm(prompt: str, model: str | None = None, think: bool = True) -> str:
    """Call local Ollama model and return the response content.

    When ``think`` is True (default), the model's explicit reasoning is enabled
    for higher recall and a large output budget is used so the thinking does not
    crowd out the final JSON. When ``think`` is False, reasoning is disabled and
    a smaller budget is used for faster, cheaper passes.
    """
    response = ollama.chat(
        model=resolve_model(model),
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        think=think,
        options={"temperature": 0.1, "num_predict": 81920 if think else 8192}
    )
    return response["message"]["content"].strip()

def _model_present(model: str) -> bool:
    """Return True if ``model`` is already installed locally in Ollama."""
    try:
        resp = ollama.list()
    except Exception:
        # If we can't tell, assume it's present so we never delete a model we
        # didn't demonstrably bring up ourselves.
        return True

    models = getattr(resp, "models", None)
    if models is None and isinstance(resp, dict):
        models = resp.get("models", [])

    installed = []
    for m in models or []:
        name = getattr(m, "model", None) or getattr(m, "name", None)
        if name is None and isinstance(m, dict):
            name = m.get("model") or m.get("name")
        if name:
            installed.append(name)

    if ":" in model:  # explicit tag → require exact match
        return model in installed
    # No tag given → match the repository regardless of tag (e.g. :latest).
    return any(n == model or n.split(":")[0] == model for n in installed)

def _ensure_model(model: str) -> bool:
    """Make sure ``model`` is available locally, pulling it if missing.

    Returns True only when this call pulled the model (i.e. it was absent
    beforehand), so the caller can decide whether cleanup is warranted.
    """
    if _model_present(model):
        return False
    print(f"[pii-sanitizer] Model '{model}' not found locally; pulling ...", flush=True)
    ollama.pull(model)
    print(f"[pii-sanitizer] Model '{model}' pulled.", flush=True)
    return True

def _remove_model(model: str | None = None) -> bool:
    """Remove the local Ollama model to reclaim disk/VRAM once the job is done.

    Best-effort: failures (e.g. model already absent) are reported but never
    raised, so cleanup can never mask a successful sanitization result.
    """
    model = resolve_model(model)
    try:
        print(f"[pii-sanitizer] Removing Ollama model '{model}' ...", flush=True)
        ollama.delete(model)
        print(f"[pii-sanitizer] Model '{model}' removed.", flush=True)
        return True
    except Exception as exc:
        print(f"[pii-sanitizer] Could not remove model '{model}': {exc}", flush=True)
        return False

def _extract_json(text: str) -> dict[str, Any]:
    """Robustly extract the first JSON object from LLM output."""
    # Try direct parse first
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Find balanced JSON
    start = text.find("{")
    if start == -1:
        raise ValueError("No JSON object found in LLM response")

    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(text)):
        char = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        else:
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    json_str = text[start : i + 1]
                    return json.loads(json_str)

    raise ValueError("Could not parse balanced JSON from LLM output")

def sanitize_text(
    text: str,
    multi_pass: int = 3,
    model: str | None = None,
    remove_if_pulled: bool = True,
    think: bool = True,
) -> dict[str, Any]:
    """
    Sanitize text by detecting and redacting PII using local LLM.
    Uses multi-pass strategy (default 3) and merges results for highest recall.

    Model selection: ``model`` wins when given; otherwise the
    ``PII_SANITIZER_MODEL`` environment variable, otherwise ``DEFAULT_MODEL``.

    Model lifecycle: if the resolved model is not already installed in Ollama, it is
    pulled automatically for this job. When ``remove_if_pulled`` is True
    (default), a model that *this run* pulled is removed once every pass has
    finished, reclaiming disk/VRAM. A model that was already installed before
    the run is always left in place. Set ``remove_if_pulled=False`` to keep even
    a freshly-pulled model resident (e.g. when sanitizing many inputs in a row).

    Reasoning: when ``think`` is True (default), the model's explicit reasoning
    is enabled for maximum recall. Set ``think=False`` for faster, lower-cost
    passes that skip reasoning.
    """
    model = resolve_model(model)

    if not text or not text.strip():
        return {"redacted_text": text, "entities_found": []}

    all_entities: list[dict] = []
    redacted_versions: list[str] = []

    base_prompt = f"{FEW_SHOT_EXAMPLES}\n\nNow process this new input:\nInput: \"{text}\"\nOutput:"

    # Bring the model up if needed; only a model we pulled is a cleanup candidate.
    try:
        pulled_by_us = _ensure_model(model)
    except Exception as exc:
        print(f"[pii-sanitizer] Could not ensure model '{model}': {exc}", flush=True)
        pulled_by_us = False

    try:
        successful_passes = 0
        total_attempts = 0
        max_attempts = max(multi_pass * 3, multi_pass)
        while successful_passes < multi_pass and total_attempts < max_attempts:
            total_attempts += 1
            pass_number = successful_passes + 1
            print(
                f"[pii-sanitizer] Pass {pass_number}/{multi_pass} started "
                f"(attempt={total_attempts}/{max_attempts}, model={model}, think={think})...",
                flush=True,
            )
            try:
                raw = _call_llm(base_prompt, model=model, think=think)
                result = _extract_json(raw)

                entities = result.get("entities_found", [])
                redacted = result.get("redacted_text", text)

                # Dedup entities by original_value
                seen = {e["original_value"] for e in all_entities}
                for ent in entities:
                    if ent.get("original_value") and ent["original_value"] not in seen:
                        all_entities.append(ent)
                        seen.add(ent["original_value"])

                redacted_versions.append(redacted)
                successful_passes += 1
                print(
                    f"[pii-sanitizer] Pass {successful_passes}/{multi_pass} completed; "
                    f"cumulative unique findings={len(all_entities)}.",
                    flush=True,
                )
            except Exception as exc:
                print(
                    f"[pii-sanitizer] Attempt {total_attempts}/{max_attempts} failed: "
                    f"{type(exc).__name__}; retrying until {multi_pass} successful passes complete.",
                    flush=True,
                )
                continue

        if successful_passes < multi_pass:
            raise RuntimeError(
                f"Only {successful_passes}/{multi_pass} sanitizer passes completed "
                f"after {total_attempts} attempts"
            )

        if not all_entities:
            return {
                "redacted_text": text,
                "entities_found": [],
                "passes_completed": len(redacted_versions),
            }

        # Final redaction using the union of all discovered entities
        final_redacted = text
        for ent in sorted(all_entities, key=lambda x: -len(x["original_value"])):  # longest first
            placeholder = f"[{ent['type']}]"
            final_redacted = final_redacted.replace(ent["original_value"], placeholder)

        return {
            "redacted_text": final_redacted,
            "entities_found": all_entities,
            "passes_completed": len(redacted_versions)
        }
    finally:
        # The sanitizer job is done — free the model only if we brought it up.
        if remove_if_pulled and pulled_by_us:
            _remove_model(model)

def sanitize_file(input_path: str, output_path: str | None = None, **kwargs) -> dict[str, Any]:
    """Sanitize a text file."""
    with open(input_path, "r", encoding="utf-8") as f:
        content = f.read()

    result = sanitize_text(content, **kwargs)

    if output_path:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(result["redacted_text"])

    return result
