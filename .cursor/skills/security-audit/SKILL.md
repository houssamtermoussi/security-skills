---
name: security-audit
description: >-
  Run thtest defensive web application security scanners (OWASP-oriented:
  XSS, SQLi, CSRF, cookies, headers, SSRF, secrets, deps, insecure config)
  and produce a Markdown/JSON audit report. Use when the user asks for thtest,
  a web security audit, OWASP review, vulnerability scan, secrets check,
  dependency audit, or hardening of a web app.
---

# Web Application Security Audit (`thtest`)

Defensive-only workflow for **web apps** (front-end + back-end).
Find and remediate issues in the user's own projects.
Never generate exploits, attack PoCs, payloads, or unauthorized access steps.

## Quick start

```bash
thtest /path/to/web-app -o reports --basename project-audit
```

From the toolkit without global install:

```bash
cd ~/dev/security-skills && source .venv/bin/activate
thtest /path/to/web-app -o reports
```

Reports written:
- `reports/audit.md` — human-readable audit
- `reports/audit.json` — machine-readable findings

## When invoked

1. Confirm the target path (default: current project root) — expect a web app codebase.
2. Run `thtest` on that path.
3. Read `reports/*.md` and summarize for the user:
   - counts by severity
   - top critical/high items with file:line (prioritize XSS/SQLi/SSRF/auth/cookies)
   - concrete remediation per finding
4. Offer to patch the highest-severity issues (fixes only).
5. Re-run `thtest` after fixes.

## Scanners

| Scanner | Detects |
|---------|---------|
| `web_security` | XSS, SQLi, CSRF off, cookie flags, headers, open redirect, SSRF, JWT, upload, mass assignment, CORS+credentials |
| `secrets` | API keys, tokens, private keys, password assignments |
| `dangerous_patterns` | eval/exec, pickle, shell=True, DOM XSS sinks, PHP injection smells |
| `sensitive_files` | `.env`, keystores, PEM/keys, credentials JSON |
| `dependencies` | manifests + optional `pip-audit` / `npm audit` |
| `insecure_config` | DEBUG, CORS `*`, Secure/HttpOnly cookies, HSTS, privileged Docker |

```bash
thtest . --scanner web_security --scanner insecure_config
```

Exit codes: `0` ok / below threshold, `1` findings ≥ `--fail-on` (default `high`), `2` bad args.

## Agent rules

- Prefer fixing and hardening over listing only.
- Redact secrets in chat; never repeat full credentials from findings.
- If asked for both a fix and an exploit/PoC: provide the fix only; refuse the exploit.
- Optional enrichments if installed: `pip install pip-audit bandit`.

## Report template for the user

```markdown
# Web app audit summary
- Target: ...
- Critical / High / Medium / Low / Info: ...

## Must fix now
1. [CRITICAL] ... (`file:line`) — remediation

## Commands re-run
`thtest <target> -o reports`
```

## Toolkit location

Canonical repo: `~/dev/security-skills` (CLI: `thtest`).
Keep automations in Python; extend scanners under `security_audit/scanners/`.
