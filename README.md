# unauth_scan — Missing-Authentication Detection for Web APIs

[![CI](https://github.com/skynetwill/unauth_scan/actions/workflows/ci.yml/badge.svg)](https://github.com/skynetwill/unauth_scan/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)



[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-red.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-77%20passing-brightgreen.svg)](tests/)

**[中文文档](README.zh-CN.md)** | English

Black-box scanner that finds endpoints which **should require login, but still return protected data or execute protected actions when all credentials are stripped** (CWE-306 / OWASP API1:2023 Broken Object Level Authorization's anonymous cousin).

What makes it different from Burp Autorize / Auth Analyzer / Autoswagger:

| Capability | unauth_scan | Autorize/Auth Analyzer | Autoswagger | PrivHunterAI | Akto |
|---|---|---|---|---|---|
| Fully automatic, no proxy/browser needed | ✅ | ❌ (Burp-driven) | ✅ | ❌ (passive proxy) | ✅ |
| **Independent re-verification of every finding** (fresh session, re-test, cache-bypass) | ✅ | ❌ | ❌ | partial | ❌ |
| **Leak-marker ground truth** (write a unique marker into the account, anonymous response containing it = confirmed) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Deterministic evidence chain + copy-paste `curl` reproduction per finding | ✅ | partial | partial | ✅ | ✅ |
| AI triage stage (optional — runs fine without an API key, Mock passthrough) | ✅ | ❌ | ❌ | ✅ (required) | ❌ |
| Built-in vulnerable demo target + ground truth + 3-stage effectiveness benchmark | ✅ | ❌ | ❌ | ❌ | ❌ |
| Sensitive file exposure check (.git/.env/backups/source maps) | ✅ | ❌ | ✅ (PII) | ❌ | ✅ |
| SARIF 2.1.0 output for GitHub Code Scanning / CI | ✅ | ❌ | ✅ | ❌ | ✅ |
| Horizontal authz (user A→B data, BOLA/IDOR) | v2 | ✅ | ❌ | ✅ | ✅ |
| RBAC matrix (multi-role) | v2 | ❌ | ❌ | ❌ | ✅ |

> Bottom line: competitors detect *candidates* and leave the verdict to you. unauth_scan **verifies** its findings with reproducible evidence, and every confirmed finding can be re-proven by a third party with a single `curl`.

## How it works

```text
API inventory + access rules
   │
   ▼
① Rule screening     send each endpoint twice (with creds / creds fully stripped),
│                     diff responses, keep only candidates
   ▼
② AI triage          (optional) sanitized evidence pack → structured verdict
│                     (conclusion / evidence / counter-evidence / confidence);
│                     no API key configured → Mock passthrough, pipeline unaffected
   ▼
③ Independent verify fresh anonymous session re-requests, leak-marker check,
│                     write-op dual-send with state check → FINAL verdict
   ▼
Evidence report      (MD/HTML/SARIF/JSON) + curl reproduction for every finding
```

Design principle: **no stage's conclusion equals "vulnerable". Only stage-③ reproducible evidence does.** AI never has final say; response bodies are treated as untrusted input with prompt-injection fencing.

## Quick start (CLI)

```bash
# 1. Start the demo target (contains known unauth vulns)
python demo_target/app.py 18080

# 2. Run a full scan
python -m app.cli scan --task examples/task_demo.json
# outputs: runs/demo/report.md, report.html, report.sarif, scan_result.json

# 3. Benchmark the 3 stages against ground truth
python -m app.cli evaluate --task examples/task_demo.json --gt demo_target/ground_truth.json
```

Task file (`examples/task_demo.json`): `base_url`, `auth_headers`, `leak_marker` (strongly recommended), `inventory` (OpenAPI yaml/json or CSV), `public_paths`, rate limits, AI parameters.

Auto-discovery is also available (OpenAPI doc probing + same-origin crawler):

```bash
python -m app.cli discover --base-url http://127.0.0.1:18080
```

## Configuring AI (optional)

The system runs fully without an AI key. Add three lines to the task file when you have one:

```json
{
  "ai_base_url": "https://your-openai-compatible-endpoint/v1",
  "ai_api_key": "sk-xxx",
  "ai_model": "your-model"
}
```

## Web service / Docker

```bash
pip install -r requirements.txt
python -m app.main                        # 0.0.0.0:8080 (docs at /docs)
# or
cd deploy && docker compose up -d --build
```

| Method | Path | Description |
|---|---|---|
| POST | /api/scans | Submit a task |
| GET | /api/scans/{id} | Status & summary (confirmed / refuted / inconclusive) |
| GET | /api/scans/{id}/report | Markdown report |
| GET | /api/scans/{id}/report_html | HTML report |
| GET | /api/scans/{id}/sarif | **SARIF 2.1.0** (GitHub Code Scanning) |
| GET | /api/scans/{id}/result | Full JSON result |
| POST | /api/scans/{id}/stop | Stop |

Env vars: `SERVICE_TOKEN` (auth — required in production), `MAX_CONCURRENT`, `RUNS_DIR`, `PORT`.

## CI integration (GitHub)

```yaml
- run: python -m app.cli scan --task .unauth-scan-task.json
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: runs/scan/report.sarif
```

Confirmed findings upload as `error`, inconclusive as `warning`, refuted are omitted — so your pipeline fails only on verified vulnerabilities.

## Safety boundaries

- Scans **authorized targets only**: hard `allowed_hosts` whitelist; external URLs inside an inventory are rejected too
- Global rate limit + concurrency cap + one-switch stop
- Evidence & logs are automatically sanitized (JWT / tokens / cookies / emails / phone numbers)
- Every finding ships an anonymized `curl` command for independent third-party verification
- Write operations are only executed in isolated environments with recoverable test data

**Legal: this tool is for authorized security testing only.** Scanning systems you don't have written permission to test is illegal in most jurisdictions — see [SECURITY.md](SECURITY.md).

## Testing

```bash
python -m pytest tests/ -v   # 77 tests: unit + e2e vs local target + service layer + acceptance
```

## Project layout

`app/` core (config/models/safety/inventory/discover/probe/screening/ai_analyst/providers/verifier/idresolve/sensfiles/report/sarif/pipeline/evaluate/cli/main) · `demo_target/` vulnerable demo + ground truth · `examples/` · `tests/` · `deploy/` Docker

Design decisions: [方案.md](方案.md) (Chinese) · [CHANGELOG](CHANGELOG.md)

## License

AGPL-3.0 — see [LICENSE](LICENSE).
