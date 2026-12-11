# Changelog

All notable changes are recorded here. Format follows
https://keepachangelog.com/en/1.1.0/ and versions follow
https://semver.org/spec/v2.0.0.html.

## [0.1.1] - 2026-12-11

Reliability and hardening fixes from a self-audit.

- Spool: a permanently rejected event no longer stalls every later event.
  Rejected payloads are kept in `spool_rejected` for review, and marker files
  are pruned so a busy decoy cannot exhaust inodes.
- Explicit loss reporting: a failed decoy spool write is counted, a decoy that
  lost events posts an `ingestion_failure` event, and the storage page shows
  pending, lost and rejected counts.
- Collector replays spooled Nest callbacks after a database outage and raises
  an operational alert when the spool stays stalled.
- Operational alerts for storage quota, failed alert delivery and repeated
  scheduler failures, deduplicated to one per hour.
- Alert storms: repeated token downloads share one alert per hour; canary hits
  keep `hit_count` and raise one high alert per token per hour.
- Admin login: single-use CSRF token with a 10 minute TTL, and a per-peer
  throttle of five failures per 15 minutes.
- Retention runs automatically every 24 hours (`HP_RETENTION_INTERVAL_HOURS`).
- Cowrie shipper writes a heartbeat; its healthcheck now fails when shipping
  stops. Collector HTTP rejections are logged.
- Compose caps container logs at 10 MB x 3. Caddy sends HSTS.
- `update.sh` rolls back automatically when a migration or health check fails.
- CI runs ruff, bandit, pip-audit and coverage with an 80% floor.

## [0.1.0] - 2026-12-10

First release.

- Collector application with admin UI (loopback/SSH tunnel only), timeline,
  sessions, tokens, alerts, artifacts and storage views.
- HTTP portal decoy and Cowrie SSH decoy with local spooling and shipping.
- Canarytokens (Nest) callback ingestion for twelve token types (web bug,
  DNS, MySQL dump, AWS keys, credit card, WireGuard, kubeconfig, MCP config,
  SQL Server, sensitive command, unique email, SVG), with planted artifacts
  served by the decoy. Composite materials correlate on callback tokens.
- Admin GUI: per-service enable/disable toggle, setup checklist, pack choice,
  draft tokens, and a canarytokens.org link on enroll pages.
- Alert rules and optional webhook/SMTP delivery.
- Evidence export, backup/restore, retention pruning, republish.
- Docker Compose deployment with Caddy edge, pinned base images and
  lockfile-based Python dependencies.
- Verified end-to-end in a local Kali VirtualBox guest:
  `./deploy/install.sh` completed and `deploy/e2e.sh` printed `e2e: ok`.
