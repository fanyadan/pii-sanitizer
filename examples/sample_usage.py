"""Run after pip install . or from the checkout using python -m examples.sample_usage."""

from pii_sanitizer import PIISanitizer

case = PIISanitizer(mode="rules")
first = case.sanitize_text("host=hana01 NFS: server 192.0.2.23 not responding")
second = case.sanitize_text("host=hana02 NFS: server 192.0.2.23 not responding")
print(first["redacted_text"])
print(second["redacted_text"])
print(second["stats"])
