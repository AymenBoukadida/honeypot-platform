# Operations

## Requirements

- Linux host, Docker with Compose v2.
- `uv` on the host for preflight and secret generation.
- 2 GB RAM and 20 GB disk recommended.
- Two DNS names: one for the decoys, one for Canarytokens callbacks.

## Install

```bash
export HP_DECOY_HOSTNAME=decoy.example.com
export HP_HOOKS_HOSTNAME=hooks.example.com
export HP_SITE_SCHEME=https
export PUBLIC_IP=203.0.113.10
./deploy/install.sh
```

`install.sh` writes `.env` with generated secrets, runs preflight, builds the
stack and waits for `/healthz`. The generated admin password is printed once.
Keep it.

The stack publishes only these ports:

- `80` and `443` for Caddy.
- `2222` for Cowrie SSH.
- `127.0.0.1:8000` for the admin app, reachable only through an SSH tunnel.

Install never edits sshd, the SSH configuration or host firewall rules.

## First setup

1. Open a tunnel: `ssh -N -L 8000:127.0.0.1:8000 user@host`
2. Open `http://127.0.0.1:8000/admin`.
3. Create the decoy services in the setup wizard. Each service shows a service
   token once.
4. Put the HTTP token in `HP_HTTP_DECOY_TOKEN` and the Cowrie token in
   `HP_COWRIE_TOKEN` in `.env`.
5. Run `docker compose up -d` to apply them.
6. Enroll a token per service and use **self-test** to prove the callback path.

If you change the admin password hash or the session secret, run
`docker compose up -d` again so the app reloads the environment.

## Backup

```bash
docker compose exec -T app mkdir -p /data/backups
docker compose exec -T app python -m honeypot.cli backup /data/backups/backup.tar.gz
docker compose cp app:/data/backups/backup.tar.gz ./backups/
```

Write the archive under `/data`, not `/tmp`. `/tmp` is a small tmpfs and a
large snapshot can exhaust the container memory limit. The archive contains a
consistent SQLite snapshot, the artifact store, the spool and a manifest with
SHA-256 hashes for every file.

## Restore

```bash
docker compose stop app cowrie-shipper
docker compose run --rm app python -m honeypot.cli restore \
  /data/backups/backup.tar.gz /data/restored
```

Restore into a path on the data volume; the container root filesystem is
read-only. Restore refuses a non-empty destination, verifies every hash, runs
migrations and keeps a failed restore out of the destination. To replace the
live data after a restore:

```bash
docker compose run --rm --entrypoint sh app -c '
  mv /data/honeypot.db /data/honeypot.db.pre-restore 2>/dev/null || true
  rm -f /data/honeypot.db-wal /data/honeypot.db-shm
  cp /data/restored/honeypot.db /data/honeypot.db
  rm -rf /data/quarantine && cp -a /data/restored/quarantine /data/quarantine
  for d in spool_pending spool_accepted spool_rejected; do
    rm -rf "/data/$d" && cp -a "/data/restored/$d" "/data/$d"
  done
  cp -a /data/restored/spool_lost.json /data/spool_lost.json 2>/dev/null || true
'
docker compose up -d
docker compose exec -T app python -m honeypot.cli republish
```

The last command rebuilds the rendered decoy files. They live on their own
volume and are not part of the data backup.

If `HP_MIGRATIONS_DIR` is unset, restore searches the source tree, `/app/migrations`
and the working directory for the Alembic scripts.

## Update

```bash
./deploy/update.sh
```

The script backs up to `$HP_BACKUP_DIR` (default `./backups`), pulls images,
runs migrations, recreates the stack and waits for health. The backup path is
printed for rollback. Use `--dry-run` to print the commands only.

## Uninstall

```bash
./deploy/uninstall.sh                 # containers and networks only
./deploy/uninstall.sh --purge-data --yes
```

The data volume is kept unless `--purge-data` and `--yes` are both present.
Nothing outside the Compose project is touched.

## Export

The dashboard is not required to read evidence. Write a bundle and read it on
any machine:

```bash
docker compose exec -T app python -m honeypot.cli export /tmp/case-1 \
  --since 2026-12-01T00:00:00Z
docker compose cp app:/tmp/case-1 ./exports/
```

The bundle holds events (JSON and CSV), sessions, tokens, artifacts, hits,
alerts and a manifest, so it opens without this application. The export is
capped, but `/tmp` is a tmpfs, so copy the bundle off the host promptly.

## Retention

The collector keeps events for 30 days or until the database reaches 8 GB,
whichever comes first. Artifacts are capped at 1 GB total, 10 MB per file,
1 MB per request body. Change the limits in `.env` and restart the app.

Pruning runs automatically every `HP_RETENTION_INTERVAL_HOURS` hours
(default 24). Set it to `0` to disable the scheduler and run it by hand:

```bash
docker compose exec -T app python -m honeypot.cli retention
```

Either way the run records a `RetentionRun` row that the storage page shows.
A quota or budget prune also raises an operational alert, once per hour at
most. A full decoy spool drops the oldest events and increments
`spool_lost.json`; the decoy then posts an `ingestion_failure` event, and the
storage page shows pending, lost and rejected counts for both spools.

## Log rotation

Compose caps every container log at 10 MB with three files. Cowrie writes its
own log inside the `cowrie-log` volume, which those caps do not cover. Rotate
it with logrotate on the host:

```conf
/var/lib/docker/volumes/honeypot_cowrie-log/_data/cowrie.json {
  daily
  rotate 7
  size 100M
  missingok
  notifempty
  copytruncate
}
```

`copytruncate` keeps the shipper's byte offset valid. Cowrie keeps writing to
the same file descriptor. The shipper detects the truncated file and restarts
from zero.

## Alerts

Canary hits, token-bearing downloads, repeated logins and new sessions create
alerts that the admin UI lists. Notifications are optional:

- `HP_ALERT_WEBHOOK_URL` posts a JSON summary to an HTTPS endpoint.
- `HP_SMTP_HOST`, `HP_SMTP_PORT`, `HP_SMTP_SENDER`, `HP_SMTP_RECIPIENTS`,
  `HP_SMTP_USERNAME`, `HP_SMTP_PASSWORD` send email.

Delivery runs in the background after the event is committed, with three
attempts per channel. Leave both unset to record alerts only. When no channel
accepts an alert, the collector records a `webhook_delivery_failed`
operational alert (once per hour, and never recursively).

Repeated token downloads in the same hour for the same token, service and
session (or source IP) share one alert instead of one per request. A canary
hit keeps `hit_count` and raises at most one high alert per token per hour.
Storage quota prunes, a stalled collector spool, repeated retention failures
and ingestion failures raise `operational` alerts. The admin page shows lost
and rejected spool counts so a failure is never silent.

## Admin access

The admin app is published only on `127.0.0.1:8000`. On some Docker setups the
container sees the bridge gateway as the peer, not `127.0.0.1`, and the admin
guard rejects it. Set `HP_ADMIN_ALLOWED_PEERS` to that address or CIDR, for
example `HP_ADMIN_ALLOWED_PEERS=172.17.0.1`. Never add a public address.

## Canary content

Planted token material is written to the `decoy-content` volume under
`HP_RENDERED_DIR` and served by the decoy under `/backups/<display-name>`.
Retiring a token removes its rendered file. The unrendered pack files remain
in `src/honeypot/packs/http/content` and still contain the `{{token}}`
placeholder.

Templates carry a `{{token}}` placeholder. Planting replaces it with the
token material exactly once. The canonical definitions live in each pack's
`pack.yaml` (`artifact_templates[].content_template`); the `.txt` copies in
`http/content` and `cowrie/honeyfs` are static duplicates.

Supported token types: `web_bug`, `dns`, `mysql_dump`, `aws_keys`,
`credit_card`, `wireguard`, `kubeconfig`, `mcp_config`, `sql_server`,
`sensitive_command`, `unique_email`, `svg`. For composite materials
(credential files and configs), a callback whose token value appears inside
the enrolled material still correlates to that token by memo. New templates
apply to services created after the update.

Known limitation: only `http-decoy` artifacts are published to the rendered
directory. Cowrie token artifacts share the same display names and the SSH
container does not mount that volume, so Cowrie tokens are tracked and
correlated but not yet planted into the SSH filesystem. Run one
`http-decoy` service per deployment; a second one reuses the same served
file names.

## Smoke test every service

Run after install and after every update. Use the hostnames from `.env`.

```bash
# all containers healthy
docker compose ps

# edge: decoy reachable, admin blocked, unknown host blocked
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: $HP_DECOY_HOSTNAME" http://127.0.0.1/
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: $HP_HOOKS_HOSTNAME" http://127.0.0.1/admin
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: unknown.invalid" http://127.0.0.1/

# http decoy: login attempt, token artifact download, oversize upload
curl -s -X POST -H "Host: $HP_DECOY_HOSTNAME" --data "username=admin&password=x" http://127.0.0.1/login
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: $HP_DECOY_HOSTNAME" http://127.0.0.1/backups/<display-name>
python3 -c "import sys; sys.stdout.write('x' * 11000000)" | \
  curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "Host: $HP_DECOY_HOSTNAME" --data-binary @- http://127.0.0.1/upload

# ssh decoy: banner, then a real login attempt with a command
nc -v 127.0.0.1 2222 </dev/null
sshpass -p test123 ssh -p 2222 -o StrictHostKeyChecking=no -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no test@127.0.0.1 "uname -a"

# nest ingest: bad secret rejected, self-test records a validation hit
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "Host: $HP_HOOKS_HOSTNAME" \
  -H "Content-Type: application/json" --data '{}' http://127.0.0.1/hooks/nest/wrong

# ops: export, prune, backup round trip
docker compose exec -T app python -m honeypot.cli export /tmp/smoke
docker compose exec -T app python -m honeypot.cli retention
docker compose exec -T app python -m honeypot.cli republish
```

Expected: decoy 200, admin 404, unknown host 404, download 200,
oversize 413, bad secret 401. Then check the admin timeline: page view,
login attempt, download, SSH connect and command events, and the Nest
validation hit should all appear, with no duplicate Cowrie events after a
shipper restart.

## Troubleshooting

- `/healthz` returns 503: the app cannot reach its database. Check that the
  `hp-data` volume is mounted and writable.
- No SSH events: Cowrie writes `cowrie.json` under
  `/cowrie/cowrie-git/var/log/cowrie` in its container. If the image changed
  that path, set `HP_COWRIE_LOG` on `cowrie-shipper` to the new path.
- No HTTP events: `HP_HTTP_DECOY_TOKEN` is empty or the service is disabled in
  the admin UI.
- Caddy serves plain HTTP: `.env` has `HP_SITE_SCHEME=http`. Set it to `https`
  after both hostnames resolve to the host.
- Admin login loops: use the tunnel on `127.0.0.1`; the admin guard rejects
  non-loopback clients.
