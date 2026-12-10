# Honeypot platform

Self-hosted decoy services with Canarytokens, a local collector, alerts and
evidence export. One operator, one Linux host, Docker Compose.

## Screenshots

![Attack timeline](docs/screenshots/timeline.png)

![Setup wizard](docs/screenshots/setup.jpg)

![Alerts](docs/screenshots/alerts.jpg)

More pages in `docs/screenshots/` (login, sessions, tokens, artifacts,
storage). Captured from a local test deployment with synthetic data.

## Requirements

- Linux host with Docker Engine and Docker Compose v2
- `uv`
- A hostname for the decoy site and one for Canarytokens callbacks
- A `canarytokens.org` account (tokens are created there, not here)
- Ports 80 and 443, plus one SSH or HTTP decoy port

Windows and Docker Desktop are not supported targets. Preflight exits 2 on
Windows by design.

Supported test environments: Debian 12, Ubuntu 22.04 or newer, x86_64.

## Manual setup you must do

The installer cannot do these steps for you:

1. Install Docker Engine, Compose v2 and `uv` on the host (Debian/Ubuntu):

   ```bash
   sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 curl
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

2. Make both hostnames resolve to the host. Use real DNS for a public
   deployment, or add both names to `/etc/hosts` for a local test.
   Preflight fails if the hooks hostname does not resolve.
3. Create an account at `https://canarytokens.org/nest/`. Tokens are created
   there by hand. Per token you paste three values back and forth: the memo
   and webhook URL from the enroll page, then the returned token material
   into the enroll form. See **First token** below.
4. If the admin tunnel answers 403, the container sees the Docker bridge
   gateway instead of loopback. Find it and allow exactly that address:

   ```bash
   docker network inspect honeypot_internal \
     --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}'
   # put the result in .env, then restart the app
   # HP_ADMIN_ALLOWED_PEERS=<gateway>
   docker compose up -d app
   ```

5. Public callbacks need a public hooks hostname over HTTPS:
   `HP_SITE_SCHEME=https`, DNS for both hostnames pointing at the host, and
   ports 80/443 reachable. A `.local.test` or localhost hostname receives
   no callbacks from canarytokens.org; provider email alerts still work.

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

For each draft token on a service enroll page:

1. Copy the **memo** and the **webhook URL**
   (`https://<hooks-hostname>/hooks/nest/<secret>`) shown there.
2. At `https://canarytokens.org/nest/`, create a token of the matching type:
   - memo field: paste the memo exactly;
   - webhook notification field: paste the webhook URL;
   - email field: your email, for provider-side alerts.
3. Copy the returned token material (web bug URL, DNS hostname, or MySQL
   text) into the enroll form material field and submit.
4. Use **self-test** on the enroll page. It proves the local path without
   changing token state.

Keeping the provider email alert on is recommended. It fires even when the
hooks hostname is not public yet.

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

0.1.0. Low and medium interaction decoys only: no real shell, no packet
capture. Install and `deploy/e2e.sh` verified in a local Kali VM guest
(2026-12-10, about 188 MiB RAM total). A hosted callback run against a real
public hooks hostname still needs an operator run. See `docs/acceptance.md`
for what is measured and what is not, and `docs/operations.md` for the
per-service smoke test list.

## License

MIT. See `LICENSE`.
