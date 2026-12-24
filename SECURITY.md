# Security & privacy
- No secrets in code or git: keys/tokens come from environment variables only; `.env` and `data/` are git-ignored.
- No telemetry. Memory is a local SQLite file you control; delete it to forget everything.
- HTTP API binds localhost by default. On a VPS set `SENTINEL_API_TOKEN` and use HTTPS via a reverse proxy.
- Browser tool blocks loopback/private/metadata targets (SSRF guard) and is off by default.
- Security testing is policy-gated: program scope, banned techniques, rate limits, own/test accounts.
  Hard-banned actions (DoS, social engineering, other users' data, credential stuffing) are always refused.
- Public/financial/account/submit/destructive actions require one-time user approval.
- Crypto tools decrypt only with a key you supply. No cracking other people's passwords.
