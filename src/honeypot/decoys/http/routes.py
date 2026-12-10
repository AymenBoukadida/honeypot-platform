from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from honeypot.decoys.http.emitter import HttpEventEmitter

FAKE_INDEX = (
    "<!doctype html><html><head><meta charset='utf-8'>"
    "<title>Sign in</title></head><body>"
    "<h1>Internal portal</h1>"
    "<form method='post' action='/login'>"
    "<label>User <input name='username'></label>"
    "<label>Password <input name='password' type='password'></label>"
    "<button type='submit'>Sign in</button>"
    "</form></body></html>"
)

READ_CHUNK = 64 * 1024


async def _read_limited(request: Request, limit: int) -> bytes | None:
    """Read the request body up to `limit` bytes. Return None when it is larger."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                return None
        except ValueError:
            return None

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _not_found(server_header: str) -> JSONResponse:
    return JSONResponse(
        {"detail": "Not found"}, status_code=404, headers={"Server": server_header}
    )


def register_routes(
    app: FastAPI,
    emitter: HttpEventEmitter,
    content_root: Path,
    max_upload_bytes: int,
    max_body_bytes: int,
    server_header: str,
    rendered_root: Path | None = None,
) -> None:
    """Register the decoy routes on `app`."""

    @app.middleware("http")
    async def _server_header(request: Request, call_next):
        response = await call_next(request)
        response.headers["Server"] = server_header
        return response

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        # Container health probes must not appear as attacker traffic.
        return JSONResponse({"detail": "OK"})

    @app.get("/")
    async def index(request: Request) -> HTMLResponse:
        emitter.emit("page_view", request, path=request.url.path)
        return HTMLResponse(FAKE_INDEX)

    @app.post("/login")
    async def login(request: Request):
        body = await _read_limited(request, max_body_bytes)
        if body is None:
            emitter.emit("request_rejected", request, path=request.url.path, reason="too_large")
            return JSONResponse(
                {"detail": "Request entity too large"}, status_code=413
            )

        form = parse_qs(body.decode("utf-8", "replace"))
        username = (form.get("username") or [""])[0][:256]
        password = (form.get("password") or [""])[0][:256]
        emitter.emit(
            "login_attempt", request, username=username, password=password
        )
        return JSONResponse({"detail": "Unauthorized"}, status_code=401)

    @app.get("/backups/{name:path}")
    async def backup(request: Request, name: str):
        normalized = {"name": name[:256]}
        if _is_unsafe_name(name):
            emitter.emit("download_missing", request, **normalized)
            return _not_found(server_header)

        path = _safe_member(content_root, name)
        if rendered_root is not None:
            rendered = _safe_member(rendered_root, name)
            if rendered is not None and rendered.is_file():
                path = rendered
        if path is None:
            emitter.emit("download_missing", request, **normalized)
            return _not_found(server_header)

        try:
            size = path.stat().st_size
        except OSError:
            emitter.emit("download_missing", request, **normalized)
            return _not_found(server_header)

        emitter.emit(
            "download_attempt", request, size=size, served=min(size, max_upload_bytes), **normalized
        )
        return StreamingResponse(
            _stream_file(path, max_upload_bytes),
            media_type="application/octet-stream",
        )

    @app.post("/upload")
    async def upload(request: Request):
        body = await _read_limited(request, max_upload_bytes)
        if body is None:
            emitter.emit("upload_rejected", request, reason="too_large")
            return JSONResponse(
                {"detail": "Payload too large"}, status_code=413
            )

        emitter.emit("upload_received", request, byte_count=len(body))
        return JSONResponse({"detail": "OK"})

    @app.get("/api/{path:path}")
    async def api(request: Request, path: str):
        emitter.emit("api_probe", request, path=path[:512])
        return _not_found(server_header)


def _is_unsafe_name(name: str) -> bool:
    return not name or "/" in name or "\\" in name or ".." in name or "\x00" in name


def _safe_member(content_root: Path, name: str) -> Path | None:
    """Return the file at `content_root/name` only when it is a direct child file."""
    root = content_root.resolve()
    candidate = root / name
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if resolved.parent != root or not resolved.is_file():
        return None
    return resolved


def _stream_file(path: Path, cap: int):
    remaining = cap
    with path.open("rb") as handle:
        while remaining > 0:
            chunk = handle.read(min(READ_CHUNK, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk
