# sqli-lab-findings

SQL injection (CWE-89) and related access-control (CWE-639) findings from self-hosted, intentionally vulnerable lab applications. Each finding documents the injection point, technique used, evidence, root cause, and remediation — with extracted values redacted.

**Environment:** Local, self-hosted lab instances (VulnShop, Risetama, NovaTrust Bank, NovaCart Academy Store)
**Scope:** All testing was performed exclusively against intentionally vulnerable applications under my own control. No production, third-party, or external systems were involved.

---

## What this repo demonstrates

| Technique | Demonstrated in | Status |
|---|---|---|
| Error-based SQLi | VulnShop `product.php`, NovaTrust `/login`, NovaTrust `/accounts/search` | Confirmed |
| UNION-based extraction | VulnShop `product.php` | Confirmed |
| Boolean-based blind | VulnShop, Risetama, NovaTrust | Confirmed |
| Time-based blind | VulnShop | Confirmed |
| Second-order SQLi | NovaCart `/profile` → `/admin/second-order-report` | Confirmed |
| Auth bypass via SQLi | NovaTrust `/login`, NovaCart `/login` | Confirmed |
| IDOR (access control) | NovaTrust `/accounts/{id}` | Confirmed |
| Methodology / negative results | Numeric-parameter probing; LIKE-clause (confirmed-unexploited) | Documented |

Every finding states exactly what was **confirmed** and what was **not demonstrated**, so impact claims map to evidence rather than assumption.

---

## Tools & environment

- **Proxy / manual testing:** Caido (Replay, HTTP History) for request capture, payload iteration, and baseline comparison
- **Manual confirmation first:** every finding was confirmed by hand (error-based, arithmetic, boolean, or time-based) before any automation
- **Lab stack:** locally hosted PHP/MySQL, Node.js/MySQL, and Python/Flask+SQLite intentionally vulnerable applications

---

## Repo layout

Findings are in `findings/` (numbered 01–08), the methodology retrospective is in `methodology/`, and remediation examples are in `remediation/`. The index below maps each finding to its target and status.

| # | Target | Endpoint | Vulnerability | Status |
|---|---|---|---|---|
| 01 | VulnShop | `product.php?id=` | UNION-based SQLi, schema + data extraction | Confirmed |
| 02 | VulnShop | `product.php?id=` | Boolean + time-based blind (same point) | Confirmed |
| 03 | Risetama | `/publications/{id}` | Boolean-based SQLi, schema enumeration | Confirmed |
| 04 | NovaTrust | `/login` | SQLi → authentication bypass | Confirmed |
| 05 | NovaTrust | `/accounts/search?q=` | SQLi in LIKE clause | Confirmed, not exploited |
| 06 | NovaTrust | `/accounts/{id}` | IDOR | Confirmed |
| 07 | NovaCart | `/profile` → `/admin/second-order-report` | Second-order SQLi | Confirmed |
| 08 | NovaCart | `/login` | SQLi → authentication bypass | Confirmed |

---

## Data-handling note

Extracted credentials, hashes, tokens, and card values are redacted in every write-up (`<hash>`, `4111 **** **** 1111`, `tok_****`). The finding is the demonstration of extraction, not the data dump. Raw output is retained locally and not published.

---

## What I'd test next

- **Finding 05 (NovaTrust LIKE clause):** double-encoded payloads (`%25%27`) and proxy-level inspection of whether the 400 originates from Express request parsing or MySQL.
- **Finding 07 (NovaCart second-order):** confirm schema via `sqlite_master` before relying on guessed column names; resolve the `released = 0` anomaly.
- **Finding 04 (NovaTrust `/login`):** isolate why UNION failed despite an ORDER BY boundary suggesting ~16 columns (likely nested query / context mismatch).

---

## Remediation

The structural fix across every SQLi finding is parameterized queries. Language-specific examples are in [`remediation/parameterized-query-examples.md`](remediation/parameterized-query-examples.md). Additional fixes noted per finding: password hashing (bcrypt/Argon2id), payment tokenization, server-side authorization checks on object references, and suppressing verbose DB errors in production.
