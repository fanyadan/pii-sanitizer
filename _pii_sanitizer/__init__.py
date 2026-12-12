"""Internal building blocks for the local redactor."""


class SanitizationError(Exception):
    """A non-sensitive diagnostic. Never attach untrusted input or responses."""
