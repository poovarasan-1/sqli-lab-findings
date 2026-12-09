# SQL Injection Research

This repo has my practical work on SQL Injection (CWE-89). I'm learning web/API security on my own and preparing for junior pentester / VAPT roles, so instead of just doing write-ups from theory, I built this to document how I actually test apps, break them, and write up the findings properly.

## Why SQLi Specifically

SQL injection is consistently one of the most critical and highly exploited vulnerabilities (OWASP Top 10). I chose it as a focus area because it requires a deep understanding of how the application talks to the database — it's not just about throwing `' OR 1=1` at a login form, but understanding query contexts, blind extraction, and how to escalate an injection into full database compromise.

## What's Inside

Each finding below is a separate assessment — tested independently, with its own evidence, payloads, and remediation steps.

| Finding | Target | What It Covers |
|---|---|---|
| [01 — VulnShop UNION-Based SQLi](findings/01-vulnshop-union.md) | E-commerce Product Page | Error-based discovery, column count enumeration, locating reflection points, and extracting schema + user credentials via UNION |
| [02 — VulnShop Blind SQLi](findings/02-vulnshop-blind-techniques.md) | E-commerce Product Page | Boolean-based logic extraction and Time-based blind confirmation on a parameter that suppresses errors |
| [03 — Risetama Boolean-Based SQLi](findings/03-risetama-boolean.md) | Publications Portal | Path-based numeric injection without comments, boolean enumeration, and schema mapping |
| [04 — NovaTrust Auth Bypass](findings/04-novatrust-auth-bypass.md) | Banking Login Portal | Comment truncation (`--`) bypassing a password check. Includes proof of arbitrary account takeover via exclusion logic |
| [05 — NovaTrust LIKE Clause SQLi](findings/05-novatrust-like-clause.md) | Banking Search API | Error-based confirmation inside a LIKE clause, documenting a transport-layer 400 Bad Request obstacle and next steps for double-encoding |
| [06 — NovaTrust IDOR](findings/06-novatrust-idor.md) | Banking Account Details | A shift to Access Control: Insecure Direct Object Reference allowing cross-account read access via sequential ID enumeration |
| [07 — NovaCart Second-Order SQLi](findings/07-novacart-second-order.md) | Academy Store | Storing a payload in a profile field that executes later on an admin report page. Bypasses standard input filtering to dump plaintext credentials |
| [08 — NovaCart Auth Bypass](findings/08-novacart-auth-bypass.md) | Academy Store | SQLite fingerprinting, bypassing a secondary application-layer password check via SQL logic, and admin login |

## Methodology Notes

These notes document the "how" and "why" behind the testing process — including mistakes made and corrected.

- [01 — Numeric Parameter Probing](methodology/01-numeric-parameter-probing.md) — The importance of testing the plainest payload first, rather than assuming a quoted context and stacking unverified assumptions

## How I Test

Mostly manual, no heavy automation:

1. **Baseline** — Capture the normal, valid response and record its length, status, and time.
2. **Probe** — Test single characters (`'`, `"`, `)`, `\`) one at a time to see how the query breaks.
3. **Context Check** — Verify if the input is numeric or string-based (e.g. using `AND 1=1` vs `AND 1=2`).
4. **Extraction** — Find the column count (`ORDER BY`), locate reflection points (`UNION SELECT`), and pull schema/data (via `information_schema` or blind logic).
5. **Document** — Write it up properly: request, response, root cause, impact, and remediation.

## Tools

- **Caido** — main tool for HTTP history, Replay, and payload iteration
- **Browser dev tools** — quick parameter checks

## A Note on How I Write These Up

I try to be honest in these reports, including when I get something wrong or hit a wall. In Finding 05, I couldn't get past a 400 Bad Request due to a URL-encoding conflict, so I documented it as "confirmed injectable, but unexploited" rather than exaggerating the impact. In Finding 07, I documented an anomaly with the SQL query structure (`released = 0`) that I couldn't fully explain, rather than hiding it. Catching your own limits is part of doing this properly.

## Disclaimer

All of this was tested against intentionally vulnerable labs and training environments where testing is explicitly authorized. Nothing here was tested against a real, non-consenting target. Extracted credentials, hashes, and PII are redacted in all evidence. Don't use anything in here against a system you don't have permission to test.
