# Finding 07 — Second-Order SQL Injection → Full Credential Disclosure

**Target:** NovaCart Academy Store (local lab, Python/Flask + SQLite)
**Entry Point:** `POST /profile` (`preferred_category` field)
**Trigger Point:** `GET /admin/second-order-report?user_id={id}`
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** 7.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

## Summary

A second-order SQL injection exists in the user profile update flow. Input saved via `/profile` is stored safely at write time, but later concatenated unsafely into a query at `/admin/second-order-report`. Because the vulnerability fires on an entirely different page from where the payload is entered, it bypasses any filtering aimed at the page where the request actually lands. The result: full plaintext credential disclosure for every account in the system.

---

## 1. Discovery & Authorization Gap

After authenticating — via an admin login bypass — I noticed a link I hadn't tested yet: `/admin/second-order-report?user_id=1`.

Loading it showed a product list, with one line that stood out: *"Stored category used for this report: books."*

That phrasing told me something important: the report page only accepts a `user_id` — it never asks for a category directly. The category (`books`) was being pulled from the database on the server's own initiative. I'd already seen a `preferred_category` field on the `/profile` form earlier in testing, and this is exactly the shape a second-order injection takes: input gets saved cleanly on one page, then gets reused unsafely in a query on a completely unrelated page later.

Before even touching injection, I logged in as a standard user (`alice`) and requested the same report URL — `/admin/second-order-report?user_id=1`. It worked. That's a separate, independent finding on its own: a Broken Access Control flaw where any authenticated user, not just admins, can pull admin reports.

## 2. Confirming the Injection

I edited my own `preferred_category` on the `/profile` form to include a single quote:

```
electronics'
```

Reloading the report page returned *"No matching records found"* rather than a hard error — a single unmatched quote inside a `WHERE category = '...'` clause often breaks the logic quietly rather than crashing outright, which is itself a soft signal worth following up on rather than dismissing.

To test for actual logic control, I saved a condition designed to always evaluate true:

```
x' OR '1'='1
```

Reloading the report returned every product across every category — 12 items total.

**What this proves:** the stored input is being concatenated directly into the SQL query that builds the report, and the logic of that query is fully controllable from a field that was entered on a completely different page.

## 3. Data Extraction

With logic control confirmed, the next step was UNION-based extraction. The report table displayed six visible columns (`Id`, `Name`, `Description`, `Category`, `Price`, `Released`), which gave a strong hint at the shape of the underlying `SELECT`.

I injected a UNION payload into the profile field itself, guessing at both the column count and the target table:

```sql
x' UNION SELECT id,username,password,role,1,1 FROM users--
```

**Result:** the report returned full, plaintext credentials for every account in the system.

**Result (redacted):**
```
admin : <plaintext> : admin
alice : <plaintext> : student
bob   : <plaintext> : student
```

## 4. Open Item: The `released = 0` Anomaly

During the true-condition test (`x' OR '1'='1`), the report returned one product marked `released = 0`.

If the underlying query were something like `WHERE category = '...' OR '1'='1' AND released = 1`, standard SQL operator precedence (`AND` binds before `OR`) should have filtered that unreleased item back out. It didn't — which means my inferred query structure is incomplete somewhere. I didn't inspect the application's source code to resolve this, so I'm documenting it as an open observation rather than presenting a query structure I can't actually confirm.

## Scope / What Was Not Done

- `sqlite_master` was not queried to independently confirm the schema — the column names used in the UNION payload were an educated guess that happened to work on the first attempt
- No write actions were attempted on the database

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize both the write (`/profile`) and the read (`/admin/second-order-report`) endpoints — the vulnerability lives at the read, regardless of how safely the value was stored |
| **Critical** | Enforce authorization checks on `/admin/` routes — the fact that a standard user could reach the admin report at all is an independent flaw |
| High | Stop storing passwords in plaintext; hash them with a slow, salted algorithm |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
