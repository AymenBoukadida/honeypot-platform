# Hosted Canarytokens Nest callback contract

Status: **skeleton only — no hosted capture has been performed.**

The implementing agent had no access to the operator's hosted Nest account and
was instructed not to create tokens or browse canarytokens.org. Nothing in this
document is an observed hosted behaviour unless a line explicitly says
"verified locally". Every hosted claim below is marked **unverified** and must
be confirmed by the operator capture procedure at the end.

The five fixtures in `tests/fixtures/nest/` are synthetic placeholders. Each
carries `"synthetic": true` and must be replaced with sanitized real captures
before the fixture set is treated as a contract record.

## Scope and method

- Target: hosted Canarytokens Nest webhook delivery to one collector path.
- Token types: Web bug, DNS, MySQL dump.
- Intended capture endpoint: `POST /capture/<secret>` in
  `scripts/nest_spike.py`.
- Local spike behaviour (verified locally by code review and a local POST):
  reads at most 256 KB of the request body, removes every `manage_url` key,
  appends one JSON line with the body and selected headers, disables uvicorn
  access logging, and returns 204 after `fsync`. A body that is not valid JSON
  is recorded as size plus SHA-256 only, never as raw text, so a stray
  `manage_url` cannot be persisted.
- Hosted provider behaviour: **unverified** throughout this document.

## Documented fields

Source: the open-source Canarytokens generic webhook formatter as recorded in
the approved design (`docs/superpowers/specs/2026-12-05-canary-native-honeypot-design.md`).
The hosted Nest service is not assumed to match this list.

| Field | Documented meaning | Required for correlation | Hosted Nest status |
|---|---|---|---|
| `token` | Provider token value | Yes | unverified |
| `memo` | Operator memo; must contain the local registration ID | Yes | unverified |
| `token_type` | Provider token type label | No | unverified |
| `channel` | Delivery channel label | No | unverified |
| `time` | Provider-side event time | No | unverified |
| `manage_url` | Management URL | Never stored, logged, or exported | unverified |
| `src_ip` | Triggering source address | No | unverified |
| `src_data` | Type-specific source detail | No | unverified |
| `additional_data` | Extra provider fields | No | unverified |

Normalization rule: only `token` and `memo` are required. All other fields are
optional and must preserve explicit missing-field semantics. `manage_url` is
stripped before any storage, log, or export.

### Fixture field coverage

All values are synthetic. Hosts use `.invalid`; tokens start with
`synthtoken`; memos start with `synth` or `hp_synth`.

| Fixture | Shape represented | Fields present | Hosted confirmation |
|---|---|---|---|
| `web_bug.json` | Web bug trigger | `token`, `token_type`, `channel`, `memo`, `time`, `src_ip`, `src_data` | unverified |
| `dns.json` | DNS trigger | same core set | unverified |
| `mysql.json` | MySQL trigger | core set plus `additional_data` | unverified |
| `validation.json` | Webhook-creation validation call | core set plus `additional_data.validation` | unverified |
| `exposed.json` | Token-exposed notice | core set plus `additional_data.token_exposed` | unverified |

The presence and exact names of `additional_data.validation` and
`additional_data.token_exposed` are **unverified guesses**. The collector must
not depend on them until the operator capture confirms or replaces them.

## Validation behaviour

Documented expectation: Nest sends a validation payload when the webhook is
created. The collector should accept it, return success, and create no attack
alert.

- Payload shape: **unverified**; `validation.json` is a placeholder.
- Whether validation carries a real `token` and `memo`: **unverified**.
- HTTP status Nest expects for validation: **unverified**. The collector will
  return 204 for any accepted body.
- Whether validation is retried on failure: **unverified**.

## Response timing

Documented expectation: the open-source formatter uses short outbound timeouts
and no application-level retry, so the endpoint must answer promptly.

- Hosted Nest timeout value: **unverified**.
- Whether a slow 204 (after `fsync`) is within the hosted timeout: **unverified**.
- Recommended collector budget until measured: answer well under one second.

## Throttling

Documented expectation: hosted Nest alert throttling can suppress webhooks
while hits remain in Nest history.

- Threshold, window, and scope (per token, per account, per source): **unverified**.
- Whether suppressed callbacks are queued and delivered later: **unverified**.
- Consequence for V1: callbacks are best-effort alert delivery, not a complete
  hit-history feed. This limitation must stay visible in the UI.

## Retry behaviour

Documented expectation: the open-source path does not retry at the application
level, and repeated webhook failures can disable a webhook.

- Retry count, backoff, and total window on non-2xx or timeout: **unverified**.
- Whether retries reuse the same body or a new timestamp: **unverified**.
- Whether a retry is distinguishable from a second trigger: **unverified**;
  deduplication must therefore use provider token, provider timestamp, and
  payload hash.
- Failure threshold that disables the webhook: **unverified**.

## Token-exposed notices

Documented expectation: token-exposed callbacks use a separate payload type and
are stored as provider notices, not normal token hits.

- Field that distinguishes an exposed notice: **unverified**;
  `channel: "token_exposed"` in `exposed.json` is a placeholder.
- Whether the normal `token` value is present: **unverified**.

## Differences from the open-source generic webhook

- Unknown. No hosted sample has been compared with an open-source sample.
- Fields added, renamed, omitted, or reordered by hosted Nest: **unverified**.
- Envelope differences such as signatures, extra headers, or content type:
  **unverified**.

## Security handling

- `manage_url` is stripped recursively by the spike before the capture line is
  written. Local behaviour only; hosted presence is **unverified**.
- The capture file is written under `data/` (git-ignored) by default.
- The secret path is compared with `hmac.compare_digest`, is never written to
  the capture record, and uvicorn access logging is disabled.
- Captured files may still contain operator identifiers, real memos, source
  addresses, and token values. Sanitize before committing fixtures.
- Never commit a real `manage_url`, account detail, or live token.

## PENDING OPERATOR CAPTURE

The operator must perform this section. The implementing agent cannot. Replace
the marked fixtures and update every "unverified" line with an observed result
plus the capture date.

### Prerequisites

- A host reachable by hosted Nest over HTTPS for the intended hook hostname.
- Access to the operator's hosted Nest account.
- A scratch directory outside version control for raw captures.

### Steps

1. Set a throwaway secret and output path, then start the spike behind the
   intended hook hostname (TLS terminated by the edge proxy):

   ```bash
   export HP_SPIKE_SECRET='<random-32-byte-hex>'
   export HP_SPIKE_OUT='/var/tmp/nest-spike.jsonl'
   uv run python scripts/nest_spike.py
   ```

   The spike listens on `127.0.0.1:8000`; put the TLS proxy in front of it.

2. In hosted Nest, create a Web bug token with the webhook URL
   `https://<hook-host>/capture/<HP_SPIKE_SECRET>` and memo
   `hp_<deployment>_<artifact>`. Record the exact creation-time HTTP exchange
   (validation call) from the capture file.

3. Trigger the Web bug once. Confirm one capture line and record the response
   status and elapsed time Nest reports or implies.

4. Repeat for one DNS token and one MySQL token. Trigger each once.

5. Exercise failure handling: stop the spike, trigger a token, wait, restart,
   and observe whether Nest retries and with what timing. Record the retry
   count and interval.

6. Exercise throttling: trigger one token repeatedly at the documented test
   rate, then inspect Nest history against the number of received callbacks.
   Record the threshold if it can be observed safely.

7. Trigger a token-exposed event if the hosted UI offers one. Record the
   distinguishing field.

8. Copy each raw line into the matching fixture file, then replace every
   operator-identifying value:
   - `token` → `synthtoken-<type>-<zero-padded-counter>`
   - `memo` → `hp_synthdeploy_<artifact>`
   - all hostnames → names under `.invalid`
   - all source addresses → TEST-NET-1/2/3 ranges (`192.0.2.0/24`,
     `198.51.100.0/24`, `203.0.113.0/24`)
   - timestamps → fixed synthetic times
   - remove `manage_url` if any capture tool reintroduced it

9. Add `"synthetic": true` to each replaced fixture only if it still contains
   no real operator values; otherwise omit the fixture and report the blocker.

10. Update this document: change "unverified" to "observed <date>" for every
    confirmed line, and replace the fixture table with the real field inventory.

### Acceptance criteria for the capture

- One sanitized fixture each for Web bug, DNS, MySQL, validation, and
  token-exposed, all passing `uv run pytest tests/unit/test_nest_fixtures.py -v`.
- No `manage_url`, real token, real memo, account identifier, or real host in
  any fixture.
- Validation, timing, throttling, retry, and token-exposed sections updated
  from placeholder to observed.
- Any hosted difference from the open-source generic webhook recorded without
  changing the normalized event contract.
