"""Temporary Nest callback capture endpoint for contract discovery.

Run this behind the intended webhook hostname, point a hosted Nest webhook at
``https://<host>/capture/<secret>``, then trigger test tokens. Each capture is
appended as one JSON line with ``manage_url`` removed. The secret path is not
written to the capture file and uvicorn access logging is disabled.

Environment:
    HP_SPIKE_SECRET  required path secret
    HP_SPIKE_OUT     output file (default: data/nest-spike.jsonl)
    HP_SPIKE_PORT    listen port (default: 8000)
"""

import hashlib
import hmac
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse

MANAGE_URL_KEY = "manage_url"
MAX_BODY_BYTES = 256 * 1024
CAPTURED_HEADERS = ("content-type", "user-agent", "x-forwarded-for", "x-real-ip")

app = FastAPI(title="nest-capture-spike")


def strip_manage_url(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: strip_manage_url(item)
            for key, item in value.items()
            if key != MANAGE_URL_KEY
        }
    if isinstance(value, list):
        return [strip_manage_url(item) for item in value]
    return value


def _secret() -> str:
    secret = os.environ.get("HP_SPIKE_SECRET", "")
    if not secret:
        raise RuntimeError("HP_SPIKE_SECRET is required")
    return secret


def _output_path() -> Path:
    return Path(os.environ.get("HP_SPIKE_OUT", "data/nest-spike.jsonl"))


@app.post("/capture/{secret}")
async def capture(secret: str, request: Request) -> Response:
    if not hmac.compare_digest(secret, _secret()):
        return PlainTextResponse("not found", status_code=404)

    body = await request.body()
    truncated = len(body) > MAX_BODY_BYTES
    body = body[:MAX_BODY_BYTES]
    record = {
        "received_at": datetime.now(UTC).isoformat(),
        "body_truncated": truncated,
        "headers": {
            name: request.headers[name]
            for name in CAPTURED_HEADERS
            if name in request.headers
        },
    }
    try:
        record["body"] = strip_manage_url(json.loads(body))
    except json.JSONDecodeError:
        # Never persist an unparsed body that may still carry manage_url.
        record["body"] = None
        record["body_invalid_json"] = True
        record["body_bytes"] = len(body)
        record["body_sha256"] = hashlib.sha256(body).hexdigest()
        text = body.decode("utf-8", errors="replace")
        if MANAGE_URL_KEY not in text.lower():
            record["body_preview"] = text[:4096]

    path = _output_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    return Response(status_code=204)


def main() -> None:
    _secret()
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=int(os.environ.get("HP_SPIKE_PORT", "8000")),
        access_log=False,
    )


if __name__ == "__main__":
    main()
