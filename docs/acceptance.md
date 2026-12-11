# Acceptance

Verification record for the V1 design. Items marked **not measured in this
environment** need a run on the VPS; the command to measure each one is given.

Measured on the development workstation:

| Check | Result |
| --- | --- |
| Unit and integration tests | `uv run pytest tests/ -q` -> 262 passed, 1 skipped (e2e: no working Linux bash here); coverage 84% (`--cov-fail-under=80` in CI) |
| Local Docker stack | Compose stack run locally with port overrides (app 18000, edge 8088, Cowrie 12222). All five services healthy. Decoy login, download and upload recorded; rendered token artifact served; Nest hit correlated and raised a high alert with webhook delivery; repeat alert deliveries suppressed; Cowrie banner answered and connect events shipped; spool drained after a collector restart; export, backup, restore and republish exercised. |
| Kali VM service run | `install.sh` deployment in a VirtualBox guest exercised end to end: both services created, six tokens enrolled and planted, HTTP login/download/upload recorded with rendered artifacts served, real SSH session shipped connect/auth/command/disconnect with no duplicates after shipper restart, synthetic Nest hits for web-bug, DNS and MySQL correlated to triggered tokens, webhook alert delivery recorded `delivered` (one POST per alert), spool drained across a collector stop, export/retention/backup/restore/republish clean. |
| Shell syntax | `bash -n` on `deploy/install.sh`, `deploy/update.sh`, `deploy/uninstall.sh`, `deploy/e2e.sh` |
| Compose contract | `docker compose config --quiet` exits 0 |
| Migration round trip | `alembic upgrade head` then `downgrade base` on a fresh `HP_DATA_DIR` |
| Backup and restore | events, token ids and artifact hashes preserved; tampered and traversal archives rejected |
| Uninstall scope | planner emits only `docker compose -p <project> down` and the project-owned volume |

| Acceptance item | Status |
| --- | --- |
| Fresh install reaches healthy decoys and a searchable test session | Measured in a Kali VirtualBox guest on 2026-12-10: `./deploy/install.sh` completed, all five services healthy, `bash deploy/e2e.sh` printed `e2e: ok`. |
| Default profile fits 2 GB RAM and 20 GB disk | Measured in the same guest run: `docker stats --no-stream` totalled about 188 MiB across the five containers; guest disk used 54G of 125G before install. |
| Cowrie login, command, disconnect, duplicate delivery and file events | Measured live in the Kali guest: password login accepted, `uname`/`id` command shipped as `command_input`, disconnect recorded, shipper restart produced no duplicates. File download events still need a manual SSH file-transfer session. |
| HTTP headers, bodies, truncation, tokened downloads, uploads, malformed requests | Covered by `tests/integration/test_http_decoy.py` and `tests/integration/test_nest_callback.py`. |
| Nest contract with recorded sanitized callbacks and one hosted end-to-end test | Recorded callbacks are synthetic fixtures. Hosted end-to-end test **not measured in this environment**; follow `docs/research/nest-contract.md` and run the self-test in the admin UI. |
| Plant, receive, correlate, alert and export for each token type | Covered by unit and integration tests with synthetic callbacks; measured live in the Kali guest for all three types. Planted material is published to the served directory and downloads raise an alert. Cowrie pack artifacts are tracked and correlated but not yet planted into the SSH filesystem. Hosted delivery is best effort and must be confirmed with a real public hostname and the self-test. |
| Retry proves no duplicate events after redelivery | Covered by ingestion deduplication tests. |
| Disk quota and spool exhaustion report explicit loss | Retention quota raises a `storage_quota_reached` operational alert. A full decoy spool increments `spool_lost.json` and the decoy posts an `ingestion_failure` event. Rejected collector events keep their payload in `spool_rejected`. The storage page shows pending, lost and rejected counts. Filling the spool on the VPS is **not measured in this environment**. |
| Public routing, private administration, container restrictions, body limits, quarantine permissions | Compose contract and unit tests cover the configuration; live routing requires `bash deploy/e2e.sh` on the VPS. |
| Backup and restore preserve configuration, history, token state and artifact hashes | Covered by `tests/integration/test_backup_restore.py`. |
| Uninstall preserves unrelated Docker resources and requires confirmation | Covered by `tests/unit/test_uninstall_scope.py`. |

## Benchmark

Run against the live stack:

```bash
uv run python scripts/bench.py --base-url http://127.0.0.1:8000 \
  --token "$HP_SERVICE_TOKEN" --events 200 --duration 10 --concurrency 8 \
  --json-out bench.json
```

The script exits 2 when the server is unreachable. No benchmark numbers are
recorded here because the stack was not started in this environment.
