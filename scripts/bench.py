"""HTTP and ingestion benchmark for a running honeypot stack.

Measures request latency and event-ingestion throughput against a live app.
It never starts containers and exits 2 when the server is unreachable.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx


@dataclass(frozen=True, slots=True)
class Report:
    base_url: str
    duration_seconds: float
    concurrency: int
    http_requests: int
    http_errors: int
    http_latency_ms_mean: float
    http_latency_ms_p95: float
    events_requested: int
    events_accepted: int
    events_per_second: float


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))
    return ordered[index]


def _probe(base_url: str) -> bool:
    try:
        response = httpx.get(f"{base_url}/healthz", timeout=5.0)
    except httpx.HTTPError:
        return False
    return response.is_success


def _load_loop(
    base_url: str, duration: float, workers: int
) -> tuple[int, int, list[float]]:
    deadline = time.monotonic() + duration
    latencies: list[float] = []
    errors = 0

    def worker() -> tuple[int, int, list[float]]:
        local: list[float] = []
        failures = 0
        with httpx.Client(timeout=5.0) as client:
            while time.monotonic() < deadline:
                started = time.perf_counter()
                try:
                    response = client.get(f"{base_url}/healthz")
                    if not response.is_success:
                        failures += 1
                except httpx.HTTPError:
                    failures += 1
                local.append((time.perf_counter() - started) * 1000.0)
        return len(local), failures, local

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for count, failures, local in pool.map(lambda _: worker(), range(workers)):
            latencies.extend(local)
            errors += failures
    return len(latencies), errors, latencies


def _ingest(base_url: str, token: str, count: int, workers: int) -> int:
    accepted = 0

    def send(index: int) -> bool:
        payload = {
            "ingestion_id": f"bench-{uuid.uuid4().hex}-{index}",
            "event_type": "page_view",
            "occurred_at": "2026-01-01T00:00:00Z",
            "source_ip": "203.0.113.10",
            "normalized": {"path": "/"},
        }
        try:
            response = httpx.post(
                f"{base_url}/internal/v1/events",
                json=payload,
                headers={"Authorization": f"Bearer {token}"},
                timeout=10.0,
            )
        except httpx.HTTPError:
            return False
        return response.is_success

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for ok in pool.map(send, range(count)):
            accepted += int(ok)
    return accepted


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--events", type=int, default=100)
    parser.add_argument("--duration", type=float, default=5.0)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--token", default=os.environ.get("HP_SERVICE_TOKEN", ""))
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if not _probe(args.base_url):
        print(f"bench: server unreachable at {args.base_url}", file=sys.stderr)
        return 2

    requests, errors, latencies = _load_loop(
        args.base_url, args.duration, args.concurrency
    )

    started = time.perf_counter()
    accepted = 0
    if args.token:
        accepted = _ingest(args.base_url, args.token, args.events, args.concurrency)
    elapsed = max(time.perf_counter() - started, 1e-9)

    report = Report(
        base_url=args.base_url,
        duration_seconds=args.duration,
        concurrency=args.concurrency,
        http_requests=requests,
        http_errors=errors,
        http_latency_ms_mean=round(statistics.fmean(latencies), 3) if latencies else 0.0,
        http_latency_ms_p95=round(_percentile(latencies, 0.95), 3),
        events_requested=args.events if args.token else 0,
        events_accepted=accepted,
        events_per_second=round(accepted / elapsed, 3),
    )

    print(json.dumps(asdict(report), indent=2))
    if args.json_out is not None:
        args.json_out.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
