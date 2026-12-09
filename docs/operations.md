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
docker compose exec -T app python -m honeypot.cli backup /tmp/backup.tar.gz
docker compose cp app:/tmp/backup.tar.gz ./backups/
```

The archive contains a consistent SQLite snapshot, the artifact store, the
spool and a manifest with SHA-256 hashes for every file.

## Restore

```bash
docker compose stop app cowrie-shipper
docker compose run --rm app python -m honeypot.cli restore \
  /backups/backup.tar.gz /data-restored
```

Restore refuses a non-empty destination, verifies every hash, runs migrations
and keeps a failed restore out of the destination. Move the restored directory
into the volume, or restore directly to a new volume, then start the stack.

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

## Retention

The collector keeps events for 30 days or until the database reaches 8 GB,
whichever comes first. Artifacts are capped at 1 GB total, 10 MB per file,
1 MB per request body. Change the limits in `.env` and restart the app.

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
