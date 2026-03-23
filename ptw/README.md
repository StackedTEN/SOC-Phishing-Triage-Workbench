# SOC Phishing Triage Workbench

A fully functional, employer-demo-ready phishing email triage platform for Security Operations Center analysts. Built with FastAPI, HTMX, and deterministic rule-based detection — no black-box AI or paid APIs required for core functionality.

---

## Why This Exists

Phishing triage is the highest-volume repetitive task in most SOCs. Analysts spend 20–30 minutes per suspicious email manually checking the same indicators. This workbench automates evidence extraction and risk scoring so analysts can focus on decisions, not data collection.

---

## Architecture

```
soc-phishing-triage-workbench/
├── app/
│   ├── main.py                         FastAPI app factory + lifespan
│   ├── core/
│   │   ├── config.py                   Pydantic Settings v2 — all config from env
│   │   ├── database.py                 Async SQLAlchemy engine + session DI
│   │   ├── logging.py                  structlog structured logging
│   │   └── security.py                 SSRF guards, filename sanitizer, hashing
│   ├── api/routes/
│   │   ├── pages.py                    GET /  ·  GET /cases  ·  GET /cases/{id}
│   │   ├── cases.py                    POST /cases/upload-email (+ attachments)
│   │   │                               POST /cases/submit-raw (+ attachments)
│   │   │                               POST /cases/{id}/notes
│   │   ├── exports.py                  GET /cases/{id}/export/markdown|html
│   │   └── enrichment.py               GET/POST /cases/{id}/enrich (optional)
│   ├── models/
│   │   ├── case.py                     TriageCase · KnownSenderDomain · EnrichmentRequest
│   │   └── domain_sighting.py          Re-export alias
│   ├── schemas/
│   │   ├── case.py                     ParsedEmail · Finding · AttachmentMeta · ExtractedURL
│   │   │                               CaseCreate · CaseDetail · CaseNoteUpdate
│   │   ├── email.py                    Re-export alias
│   │   └── finding.py                  Re-export alias
│   ├── services/
│   │   ├── email_parser.py             RFC 822 / MIME parser (stdlib only, no shell)
│   │   ├── phishing_detector.py        20 deterministic detection rules
│   │   ├── scoring.py                  Score aggregation + verdict bands
│   │   ├── triage_service.py           Orchestration: parse → detect → score → persist
│   │   ├── report_generator.py         Markdown + HTML report generation
│   │   └── enrichment_service.py       VT + URLScan adapters — disabled by default
│   ├── repositories/
│   │   ├── case_repository.py
│   │   └── domain_repository.py
│   ├── utils/
│   │   ├── url_utils.py                URL extraction, shortener/IP/punycode detection
│   │   ├── html_sanitizer.py           bleach-based HTML sanitizer
│   │   └── file_utils.py               Safe upload storage + path traversal prevention
│   ├── templates/
│   │   ├── base.html
│   │   ├── index.html                  Upload zone + paste tabs + detached attachment UI
│   │   ├── cases_list.html             Paginated with verdict filter
│   │   ├── case_detail.html            Findings accordion + URL/attachment/body/hops tabs
│   │   ├── error.html
│   │   ├── enrichment.html             Disclosure warning + human-in-the-loop confirmation
│   │   └── partials/
│   │       ├── enrich_results.html
│   │       └── enrich_error.html
│   └── static/css/app.css              Dark industrial stylesheet
├── sample_data/                        6 realistic .eml files
├── tests/
│   ├── conftest.py
│   ├── unit/                           email_parser · phishing_detector · scoring
│   │                                   html_sanitizer · domain_repository
│   └── integration/                    upload_flow (incl. detached attachments)
│                                       raw_submission · case_routes · export_routes
│                                       notes_update · enrichment_service
└── scripts/seed_db.py
```

**Request flow:**
```
POST /cases/upload-email  (+ optional detached attachments)
  └─ triage_service
       ├─ email_parser      → ParsedEmail  (+ merges detached attachment metadata)
       ├─ phishing_detector → [Finding, ...]   (20 deterministic rules)
       ├─ scoring           → score + verdict
       └─ case_repository   → TriageCase (SQLite)
            └─ domain_repository  (upsert sender domain)
```

---

## Setup

### Requirements
- Python 3.12+

### Install

```bash
git clone <repo>
cd soc-phishing-triage-workbench
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
```

### Run

```bash
make run
# → http://127.0.0.1:8000
```

### Seed demo data

```bash
make seed
# → ingests all 6 sample emails and creates demo cases
```

---

## How to Test

```bash
make test            # 144 tests (unit + integration)
make test-cov        # with HTML coverage report
pytest tests/unit/                # unit tests only
pytest tests/integration/         # integration tests only
```

---

## Example Workflow

1. Navigate to `http://127.0.0.1:8000`
2. Drop `sample_data/credential_phish.eml` onto the upload zone
3. Optionally attach any suspicious files to the **Detached Attachments** zone — they are hashed and extension-analyzed but never opened or executed
4. Review the **Likely Phishing / 100** verdict banner
5. Expand findings — each shows exact evidence and explanation
6. Check the URLs tab — raw IP URL flagged, anchor mismatch flagged
7. Add analyst notes and save
8. Export Markdown or HTML report for your ticketing system

---

## Routes

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Intake page — upload zone and paste forms |
| POST | `/cases/upload-email` | Submit .eml file + optional detached attachments |
| POST | `/cases/submit-raw` | Submit raw headers/body + optional detached attachments |
| GET | `/cases` | Paginated case list with verdict filter |
| GET | `/cases/{case_id}` | Full case detail — findings, URLs, attachments, body |
| POST | `/cases/{case_id}/notes` | Update analyst notes |
| GET | `/cases/{case_id}/export/markdown` | Download Markdown report |
| GET | `/cases/{case_id}/export/html` | Download self-contained HTML report |
| GET | `/cases/{case_id}/enrich` | Optional threat intel panel (disabled by default) |
| POST | `/cases/{case_id}/enrich` | Submit indicators — analyst confirmation required |

---

## Detached Attachment Upload

Both ingestion paths support detached attachment uploads:

- On the **Upload .eml** form: drop additional attachment files alongside the .eml
- On the **Paste Raw** form: same attachment zone below the paste area

Constraints:
- Maximum 5 files per submission
- Maximum 10 MB per attachment
- Only hashes (MD5/SHA1/SHA256) and metadata are recorded
- Attachments are **never executed, opened, or stored for detonation**
- Executable, macro-enabled, and archive extensions trigger additional findings

---

## Detection Rules (20 rules)

| Rule ID | Severity | Score |
|---------|----------|-------|
| REPLY_TO_MISMATCH | high | +25 |
| RETURN_PATH_MISMATCH | medium | +15 |
| DISPLAY_NAME_SPOOF | high | +20 |
| SPF_FAIL | high | +20 |
| SPF_SOFTFAIL | medium | +10 |
| SPF_MISSING | low | +5 |
| DKIM_FAIL | high | +20 |
| DKIM_MISSING | low | +5 |
| DMARC_FAIL | critical | +25 |
| DMARC_MISSING | low | +5 |
| SUSPICIOUS_TLD | medium | +15 |
| PUNYCODE_DOMAIN / PUNYCODE_URL | high | +20 / +15 |
| RAW_IP_URL | high | +20 |
| URL_ANCHOR_MISMATCH | high | +20 |
| URL_SHORTENER | medium | +10 |
| EXCESSIVE_LINKS | low | +5 |
| CREDENTIAL_LANGUAGE | high | +20 |
| URGENCY_LANGUAGE | medium | +10 |
| EXECUTABLE_ATTACHMENT | critical | +30 |
| MACRO_ATTACHMENT | high | +20 |
| SUSPICIOUS_ARCHIVE | medium | +15 |
| NEW_SENDER_DOMAIN | low | +8 |
| MALFORMED_AUTH_RESULTS | medium | +15 |
| MANY_RECEIVED_HOPS | low | +5 |

Verdict bands (configurable): 0–19 Low Concern · 20–49 Suspicious · 50+ Likely Phishing

---

## Optional Threat Intel Enrichment

Disabled by default — the core workflow requires no external APIs.

To enable:

```bash
# .env
ENABLE_VIRUSTOTAL=true
VIRUSTOTAL_API_KEY=your-key

ENABLE_URLSCAN=true
URLSCAN_API_KEY=your-key
```

**Human-in-the-loop**: analyst selects indicators on the Threat Intel page → reads the External Disclosure Warning → checks the confirmation checkbox → clicks Submit. No automatic external lookups ever occur.

---

## Sample Data

| File | Score | Verdict |
|------|-------|---------|
| `benign_business_email.eml` | ~18 | 🟢 Low Concern |
| `suspicious_marketing_lure.eml` | ~53 | 🔴 Likely Phishing |
| `credential_phish.eml` | 100 | 🔴 Likely Phishing |
| `reply_to_mismatch.eml` | ~48 | 🟡 Suspicious |
| `auth_failures.eml` | 100 | 🔴 Likely Phishing |
| `suspicious_attachment.eml` | ~78 | 🔴 Likely Phishing |

---

## Security Controls

| Control | Implementation |
|---------|---------------|
| Upload size limit | 5 MB for .eml, 10 MB per detached attachment |
| File type validation | Extension allowlist for .eml |
| Filename sanitization | UUID-based storage; client filenames stripped of path/special chars |
| Path traversal prevention | `resolve()` + prefix assertion before any write |
| HTML sanitization | bleach strips scripts/events; hrefs deactivated in preview |
| No URL auto-fetching | URLs scored but never fetched automatically |
| No attachment execution | Detached attachments hashed only — never opened |
| SSRF protection | Blocks RFC1918, loopback, link-local, 169.254.169.254 |
| No stack traces in UI | Generic user messages; structured logs to stdout |
| Input validation | Pydantic v2 on all form data and API payloads |
| Safe logging | structlog; raw email body never logged in full |
| Enrichment gating | `analyst_confirmed=yes` required; services off by default |
| No eval / no shell | All parsing uses Python stdlib only |

---

## Limitations

- Single-user local SQLite — no authentication; proxy for shared deployments
- No IMAP/M365 polling — manual ingestion only
- No attachment sandboxing — files are hashed and extension-analyzed, not detonated
- Auth results parsed from headers — signatures not cryptographically re-verified
- Enrichment is opt-in — no live threat intel by default

---

## Future Enhancements

- IMAP inbox polling for automated ingestion
- Campaign correlation by sender domain / subject pattern clustering
- MISP / STIX / TAXII IOC export
- Multi-analyst assignment and audit trail
- Docker Compose with Nginx auth proxy

---

## Interview Demo Script

**Opening (30 sec):** "This SOC phishing triage workbench solves the highest-volume analyst task: identifying suspicious emails. Every score point is explainable — no black box. And it supports detached attachment analysis so you can hash and flag suspicious files alongside the email."

**Demo (5 min):**
1. `http://localhost:8000` — show dual intake form with detached attachment zones
2. Drop `credential_phish.eml` → score 100, Likely Phishing
3. Expand DMARC_FAIL finding — show evidence header value and explanation
4. URLs tab — raw IP URL flagged, anchor mismatch flagged
5. Add analyst note → save
6. Export HTML report — self-contained, reads like SOC output
7. Cases list — show verdict filter across all 6 seeded samples

**Technical talking points:**
- Deterministic rules — every score traces to a header value or pattern match
- bleach HTML sanitization — raw email HTML never reaches the browser
- SSRF guards cover RFC1918, metadata endpoints, loopback — any outbound path uses the same checks
- Detached attachments: hashed, never opened, extension-flagged — safe by design
- Enrichment: three independent gates before any IOC leaves the environment
