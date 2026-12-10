# Honeypot platform

Self-hosted decoy services with Canarytokens, a local collector, alerts and
evidence export. One operator, one Linux host, Docker Compose.

## Requirements

- Linux host with Docker Engine and Docker Compose v2
- `uv`
- A hostname for the decoy site and one for Canarytokens callbacks
- A `canarytokens.org` account (tokens are created there, not here)
- Ports 80 and 443, plus one SSH or HTTP decoy port

Windows and Docker Desktop are not supported targets. Preflight exits 2 on
Windows by design.

## Install

1. Clone the repository and enter it.
2. Set the two hostnames and run the installer:
   ```bash
   HP_DECOY_HOSTNAME=decoy.example.com \
   HP_HOOKS_HOSTNAME=hooks.example.com \
   ./deploy/install.sh
   ```
   The installer generates `.env`, prints the admin password once, runs
   preflight, builds the images and starts the stack.
3. Open the admin tunnel and sign in:
   ```bash
   ssh -N -L 8000:127.0.0.1:8000 user@host
   ```
   Open `http://127.0.0.1:8000/admin`.
4. In the setup wizard, create the decoy services. Each service shows a
   service token once.
5. Paste the HTTP token into `HP_HTTP_DECOY_TOKEN` and the Cowrie token into
   `HP_COWRIE_TOKEN` in `.env`, then run `docker compose up -d`.

If DNS is not ready, set `HP_SITE_SCHEME=http` and `PUBLIC_IP` in `.env` before
starting. Use `https` when both hostnames resolve to this host.

## First token

Create a token at `https://canarytokens.org/nest/`, copy the callback URL into
the matching webhook settings field, and use **self-test** on the enroll page.
The self-test proves the path without changing token state.

## Operations

```bash
# logs
docker compose logs -f app

# update
./deploy/update.sh

# backup (write under /data, not /tmp)
docker compose exec -T app mkdir -p /data/backups
docker compose exec -T app python -m honeypot.cli backup /data/backups/backup.tar.gz
docker compose cp app:/data/backups/backup.tar.gz ./backups/

# restore
docker compose run --rm app python -m honeypot.cli restore \
  /data/backups/backup.tar.gz /data/restored

# prune aged data (schedule with cron)
docker compose exec -T app python -m honeypot.cli retention

# export evidence without the dashboard
docker compose exec -T app python -m honeypot.cli export /tmp/case-1
docker compose cp app:/tmp/case-1 ./exports/
```

Retention is 30 days or 8 GB, whichever comes first. Artifacts are capped at
1 GB total, 10 MB per file and 1 MB per request body. Change the limits in
`.env` and restart.

## Security notes

- Only Caddy publishes 80 and 443. The app publishes `127.0.0.1:8000`.
- `/admin` returns 404 at the edge and accepts only loopback peers, plus any
  address in `HP_ADMIN_ALLOWED_PEERS`.
- Cowrie publishes port 2222, never 22.
- Containers drop capabilities, run read-only, and have no Docker socket.
- Nest callbacks are secret-path webhooks. Access logs are disabled so the
  path is not written to a log.
- Alerts are recorded locally. Optional delivery uses
  `HP_ALERT_WEBHOOK_URL` or the `HP_SMTP_*` settings.

## Status

V1. Low and medium interaction decoys only: no real shell, no packet capture.
The full Docker end-to-end run and the hosted Nest callback test still need a
real VPS. See `docs/acceptance.md` for what is measured and what is not.

## License

MIT. See `LICENSE`.
