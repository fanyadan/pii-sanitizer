"""Optional, local-only integrations. Never provide a restoration endpoint."""

import argparse
import os
import secrets
import stat
from pathlib import Path

from pii_sanitizer import PIISanitizer, sanitize_text

from .cli import options

_MAX_INPUT = 256 * 1024


def create_app(token: str, **settings):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    if len(token) < 32 or not token.isascii() or any(c.isspace() for c in token):
        raise ValueError("Set a random PII_API_TOKEN of at least 32 ASCII characters")
    expected = ("Bearer " + token).encode("ascii")

    def reply(result, code=200):
        return JSONResponse(result, status_code=code, headers={"Cache-Control": "no-store"})

    async def redact(request):
        auth = request.headers.get("authorization", "").encode()
        if "origin" in request.headers or not secrets.compare_digest(auth, expected):
            return reply({"status": "unauthorized"}, 401)
        if request.headers.get("content-type", "").split(";")[0].strip() != "text/plain":
            return reply({"status": "text/plain required"}, 415)
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > _MAX_INPUT:
                    return reply({"status": "too large"}, 413)
                body.extend(chunk)
            result = await run_in_threadpool(sanitize_text, body.decode("utf-8"), **settings)
            return reply(
                {
                    "status": "ok",
                    "redacted_text": result["redacted_text"],
                    "mode": result["mode"],
                    "stats": result["stats"],
                }
            )
        except Exception:  # noqa: BLE001 - redact all external error messages
            # Validation frameworks can otherwise echo the offending input.
            return reply({"status": "blocked"}, 422)

    return Starlette(routes=[Route("/v1/sanitize", redact, methods=["POST"])])


def serve_http():
    import uvicorn

    parser = argparse.ArgumentParser(description="Serve redaction on 127.0.0.1")
    options(parser)
    parser.add_argument("--port", type=int, default=8765)
    config = vars(parser.parse_args())
    port = config.pop("port")
    app = create_app(os.environ.get("PII_API_TOKEN", ""), **config)
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        proxy_headers=False,
        access_log=False,
        limit_concurrency=8,
    )


def create_mcp(files: list[Path], **settings):
    """Snapshot only operator-selected files. A remote model never supplies a path."""
    from mcp.server.fastmcp import FastMCP

    server = FastMCP("pii-sanitizer", log_level="ERROR")
    cases = {}
    sanitizer = PIISanitizer(**settings)
    for i, path in enumerate(files, 1):
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("Choose a regular file")
        with path.open("rb") as stream:
            content = stream.read(_MAX_INPUT + 1)
        if len(content) > _MAX_INPUT:
            raise ValueError("Input too large for MCP")
        # Bind only public results. Do not retain original files in tool closures.
        result = sanitizer.sanitize_text(content.decode("utf-8"))
        cases[f"case{i}"] = result["redacted_text"]

    # The last selected file can identify a literal in an earlier snapshot.
    # Check the entire batch before binding anything to the MCP tool.
    sanitizer._mapping.verify_document(cases.values())

    @server.tool()
    def read_sanitized(case: str = "case1") -> dict:
        """Read preprocessed text by the operator's alias, for example case1."""
        if case not in cases:
            return {"status": "unknown case"}
        return {"status": "ok", "redacted_text": cases[case]}

    return server


def serve_mcp():
    parser = argparse.ArgumentParser(description="Read pre-sanitized local cases over stdio")
    options(parser)
    parser.add_argument("files", nargs="+", type=Path)
    config = vars(parser.parse_args())
    paths = config.pop("files")
    try:
        server = create_mcp(paths, **config)
    except Exception:  # noqa: BLE001 - redact all external error messages
        parser.exit(2, "Cannot prepare local cases. No data released.\n")
    server.run(transport="stdio")
