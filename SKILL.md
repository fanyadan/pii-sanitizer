---
name: pii-sanitizer
description: High-accuracy PII redaction using local LLM (gemma4:26b) with comprehensive global sector coverage.
version: 4.0.0
author: Hermes Agent
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [pii, privacy, redaction, llm, gemma, security, sanitization, global]
---

# PII Sanitizer Skill (Global v4.0)

This version features a significantly enhanced system prompt covering sensitive data across **all major global sectors** and regulatory frameworks.

## Key Improvements in v4.0

- Covers 10 major categories of sensitive data worldwide
- Explicitly treats medical age, sex/gender, clinical findings, measurements, diagnoses, and treatment details as sensitive values, even without a direct identifier
- Explicit guidance on **re-identification risk**
- Supports GDPR, CCPA, PIPEDA, LGPD, PDPA, POPIA and other frameworks
- Conservative approach with clear decision rules
- Expanded placeholder types for better clarity

## Supported Sectors

- Healthcare & Medical
- Finance, Banking & Insurance
- Employment & HR
- Legal & Criminal Justice
- Education
- Government & Public Sector
- Technology & Digital Services
- Retail & E-commerce
- Real Estate
- Transportation & Logistics
- Telecommunications
- Energy & Utilities
- Media & Entertainment
- Non-profit & Charity

## Usage

```python
from pii_sanitizer import sanitize_text, sanitize_file

result = sanitize_text("Patient Elena Rodriguez, SSN 612-34-7890, Salary $125,000")
print(result["redacted_text"])
```

## Notes

- Uses local `gemma4:26b` model
- Gemma 4 thinking is enabled by default for maximum contextual recall, with `num_predict=81920` so the reasoning phase has enough budget to still produce the required JSON response. Toggle it via the `think` argument: pass `think=False` to `sanitize_text`/`sanitize_file` for faster, lower-cost passes that skip reasoning (a smaller `num_predict=8192` budget is used in that mode)
- Supports multi-pass mode for higher accuracy
- **Self-managing model lifecycle**: if `gemma4:26b` is not already installed, the sanitizer pulls it for the job and then removes it once done (`ollama.delete`) to reclaim disk/VRAM. A model that was **already installed before the run is always kept** — only a model the sanitizer itself brought up is cleaned up. Pass `remove_if_pulled=False` to `sanitize_text`/`sanitize_file` to keep even a freshly-pulled model resident when processing many inputs in a row.
- **Always emit progress output** during LLM inference (user strongly dislikes silent execution on long-running tasks)
- Runs 100% locally with no data leaving your system
- Recommended for high-stakes or regulated environments