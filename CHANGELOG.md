# Changelog

All notable changes are recorded here. Format follows
https://keepachangelog.com/en/1.1.0/ and versions follow
https://semver.org/spec/v2.0.0.html.

## [Unreleased]

- Admin GUI: per-service enable/disable toggle (stops event collection),
  setup progress checklist, pack selector and checkbox confirmations in
  the setup form, draft tokens listed on the services page, and a direct
  link to canarytokens.org on token enroll pages.
- Only `http-decoy` artifacts publish to the served directory. Cowrie pack
  artifacts share display names and previously overwrote HTTP files.
- Nine new canary token types: AWS keys, credit card, WireGuard, kubeconfig,
  MCP config, SQL Server, sensitive command, unique email, SVG. Composite
  materials correlate on callback tokens embedded in the enrolled block.

## [0.1.0] - 2026-12-10

First release.

- Collector application with admin UI (loopback/SSH tunnel only), timeline,
  sessions, tokens, alerts, artifacts and storage views.
- HTTP portal decoy and Cowrie SSH decoy with local spooling and shipping.
- Canarytokens (Nest) callback ingestion for web bug, DNS and MySQL dump
  tokens, with planted artifacts served by the decoy.
- Alert rules and optional webhook/SMTP delivery.
- Evidence export, backup/restore, retention pruning, republish.
- Docker Compose deployment with Caddy edge, pinned base images and
  lockfile-based Python dependencies.
- Verified end-to-end in a local Kali VirtualBox guest:
  `./deploy/install.sh` completed and `deploy/e2e.sh` printed `e2e: ok`.
