# Sentinel Agent

Open-source personal AI agent you run on your own laptop or VPS — your data,
your keys, your rules. Voice, chat and image input; long-term memory; browser
tool; and a policy engine for authorised security / bug-bounty work.

> Status: v0.3.0 — working core + dashboard + reverse engineering + audit chain, zero-dependency. Optional browser/voice extras.

## Why
Cloud agents hold your memory and keys. Sentinel runs where you put it:
local SQLite memory, model keys from environment only, no telemetry, MIT licence.

## Features
- **Chat + voice + image interfaces** — text CLI/HTTP now; voice via optional
  `faster-whisper`/`pyttsx3`; image validation/inspection before vision models.
- **Memory** — SQLite messages + facts, literal substring search/forget
  (`%`/`_` in a query are plain characters, never delete-all wildcards).
  Delete `data/` = forget all.
- **Model router** — OpenRouter (cloud) or Ollama (fully local), or none (tool-only mode).
- **Browser tool** — Playwright (optional, off by default), SSRF-guarded URL
  validation (encoded loopback/metadata forms like `2130706433`, `0x7f000001`,
  `0177.0.0.1`, `127.1` and `*.localhost` are blocked, not just literal IPs).
- **Bug-bounty policy engine** — checks program scope patterns (matched
  against the target host, never a name borrowed from its path/query/fragment;
  trailing-dot/`%`-encoded host spellings count as the same host), allowed/banned
  techniques, rate limits, own/test accounts. A technique a program *explicitly*
  allows (e.g. brute force) may run within limits with approval; banned or
  out-of-scope techniques are refused. Hard-banned: DoS, social engineering,
  other users' data, credential stuffing, payment-processor testing.
  Technique names are canonicalised first, so alias spellings
  ("denial of service", "DoS attack", "phishing", "brute-force attack")
  cannot slip past the hard-ban / explicit-allow lists.
- **Crypto & forensics** — hash identification, SHA/HMAC, base64/32/hex/url/rot13,
  XOR with your key, JWT decode (unverified, labelled), file hash/magic/entropy,
  strings extraction, log summary.
- **Web dashboard** — single page at `/` (no CDN/external assets) to manage and
  execute everything: chat, policy check, crypto, reverse/forensics file
  analysis, memory, approval queue, redacted config. Token kept in
  sessionStorage only.
- **Reverse engineering** — static, read-only inspection of samples you own or
  are authorised to analyse (never executed): file type/magic, hashes, entropy,
  ASCII/UTF-16 strings, hex view, PE sections/imports, ELF header/sections,
  APK/ZIP entries/DEX/native libs/certificates. 20 MB max.
- **Approval gates** — public posts, external sends, financial, account changes,
  report submission and destructive actions need one-time expiring user approval.
  Action names are canonicalised too ("public post" = `public_post`).
  Expired approvals are pruned and can never be approved; pending queue is capped.
- **Audit hash-chain + structured logging** — every run/policy/approval outcome
  is appended to a tamper-evident SHA-256 hash chain (command content is hashed,
  never stored; secret-looking values are redacted). Verify with
  `python3 -m sentinel audit verify <file>` or `GET /audit/verify`. Server logs
  are single-line JSON (method/path/status only — never headers or bodies).
- **Scope-document parser** — paste a program's scope text, get reviewable
  rules JSON (`sentinel scope-parse scope.txt`, `POST /policy/parse-scope`):
  in/out hosts, allowed/banned techniques, strictest stated rate limit.
  Unclassified hosts land out-of-scope, hard-banned techniques are never
  emitted as allowed, and output is marked `review_required`.
- **Server hardening** — security headers (CSP, frame-deny, no-referrer,
  no-store), per-IP rate limiting (`429` + `Retry-After`), request ids,
  `405`/`500` JSON instead of dropped connections, `/version` endpoint.
- **Config validation** — bad port/provider/URL/boolean env values fail fast
  with a readable message; `python3 -m sentinel config` shows the redacted
  config plus risky-setup warnings (e.g. public bind without API token).
- **Gated external-tools registry** — metadata + policy gate for well-known
  external security tools (Maigret, Holehe, Shodan, HexStrike, Shannon).
  Sentinel does **not** install, bundle, copy, or run them; it only answers
  allow / deny / approval-required. OSINT-on-people tools are denied by
  default — only an own-username/own-email self-check with explicit approval
  may proceed. Shodan-style lookups need `SHODAN_API_KEY` in the environment
  plus an in-scope, approved target. Automated pentest agents may only be
  used inside an approved scope through the approval queue, and hard-banned
  techniques stay blocked.

## Quick start (local)
```bash
python3 -m sentinel chat "remember city=Example"
python3 -m sentinel chat "recall city"
python3 -m sentinel hash hello
python3 -m sentinel policy brute_force --target https://api.example.com/login \
  --allowed idor,brute_force --in-scope '*.example.com'
python3 -m sentinel reverse ./sample.apk
python3 -m sentinel external-tools                 # gated registry (metadata only)
python3 -m sentinel external-tools maigret         # check one: deny/approval/allow, never runs it
python3 -m sentinel scope-parse scope.txt          # scope document -> rules JSON (review it)
python3 -m sentinel audit verify data/audit.jsonl  # verify hash-chained evidence log
python3 -m sentinel config                         # redacted config + warnings
python3 -m sentinel serve        # dashboard http://127.0.0.1:8000/
```

## Docker / VPS
```bash
cp .env.example .env   # edit: set SENTINEL_API_TOKEN, model provider/key
docker compose up -d --build
curl http://127.0.0.1:8000/health
```
Compose binds localhost only, runs non-root, read-only FS, drops capabilities.
For remote access put HTTPS reverse proxy in front and keep the API token set.

## Configuration (environment only)
| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_MODEL_PROVIDER` | `none` | `openrouter` or `ollama` |
| `SENTINEL_MODEL` | provider default | model name |
| `OPENROUTER_API_KEY` | — | env only, never committed/logged |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | local Ollama |
| `SENTINEL_API_TOKEN` | — | bearer token for HTTP API |
| `SENTINEL_BROWSER_ENABLED` | `0` | enable Playwright browser tool |
| `SENTINEL_VOICE_ENABLED` | `0` | enable voice in/out |
| `SENTINEL_DB_PATH` | `data/sentinel.db` | SQLite memory |
| `SENTINEL_LOG_LEVEL` | `info` | `debug`/`info`/`warning`/`error` |
| `SENTINEL_HTTP_RATE_LIMIT_PER_MIN` | `600` | per-IP HTTP limit, `0` disables |
| `SENTINEL_APPROVAL_TTL_SECONDS` | `900` | approval expiry (30–86400) |
| `SENTINEL_AUDIT_PATH` | — | JSONL mirror of audit chain (empty = RAM only) |

## HTTP API
`GET /` dashboard · `GET /health` · `GET /version` · `GET /config` (redacted) · `GET /api/tools`
`GET /audit` · `GET /audit/verify` (hash-chain evidence, auth required)
`GET /memory/recent` · `GET /memory/facts` · `GET /approvals` · `GET /approvals/count` (badge polling: count only, no ids/details)
`POST /chat {message, technique?, target?, program_rules?, action?, approval_token?}`
`POST /policy/check {technique, target, program_rules}`
`POST /policy/parse-scope {text, name?}` → rules JSON, `review_required`
`GET /external-tools` · `POST /external-tools/check {tool, target?, technique?, subject_owner?, approved?, program_rules?}` → allow/deny/approval_required (never executes anything)
`POST /crypto/run {op: identify-hash|hash|encode|decode|jwt, value, scheme?}`
`POST /reverse/analyze {filename, data_base64}` (also `/forensics/analyze`)
`POST /memory/fact {key,value}` · `POST /memory/search {query}`
`POST /approvals/request|approve|reject`
Malformed JSON, non-object bodies and wrong-typed fields get `400 {"error": ...}`
(never a dropped connection); `null` means the field is absent.

## Optional extras
```bash
pip install ".[browser,voice]"
playwright install chromium
```

## Tests
```bash
python3 -m unittest discover -s tests -v   # or: pytest -q
```

## Roadmap
v0.3 streaming chat UI + WhatsApp/Telegram gateway · v0.3 plugin/skills system,
recon + report-draft tools · v1.0 signed releases, plugin marketplace.

## Licence
MIT — see `LICENSE`. Security/privacy: see `SECURITY.md`.
