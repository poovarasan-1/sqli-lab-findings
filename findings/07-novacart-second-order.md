# Finding 07 — Second-Order SQL Injection → Credential Disclosure

**Target:** NovaCart Academy Store (local lab, Python/Flask + SQLite)
**Entry Point:** `POST /profile` (`preferred_category` field)
**Trigger Point:** `GET /admin/second-order-report?user_id={id}`
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N``
**Adjacent finding:** Broken Access Control (CWE-284) — the admin report page is reachable by any authenticated user, independent of the injection (see Chapter 02)

*(Scored as confidentiality-only. The extracted credentials would, if valid, grant access to other accounts — but that follow-on access was not independently demonstrated in this engagement, so the score is not increased on the assumption alone.)*

## Executive Summary

The `preferred_category` field on the user profile page (`POST /profile`) is stored safely at write time, but is later concatenated unsafely into a SQL query on an unrelated admin report page (`GET /admin/second-order-report`). Because the vulnerability only fires on a page different from where the payload is entered, it's a second-order injection — the kind that typical input filtering on the entry point itself would never catch.

Exploitation confirmed full credential disclosure: usernames, passwords, and roles for every account in the system, extracted via a UNION payload planted through the profile field. A separate, independent Broken Access Control issue was also identified along the way — any standard user, not just admins, could load the admin report page.

---

## The Investigation

### Chapter 01 — A Line Worth Following Up On

After authenticating — via an admin login bypass — I noticed a link I hadn't tested yet: `/admin/second-order-report?user_id=1`.

Loading it showed a product list, with one line that stood out: *"Stored category used for this report: books."*

![Admin report page showing the stored category line](../evidence/07-novacart-second-order/01-report-stored-category.png)

That phrasing was suspicious, not yet confirmed as anything. The report page only accepts a `user_id` in its URL — it never asks for a category directly. If the category shown here (`books`) was being pulled from stored data rather than passed in this request, that raised an obvious question worth testing: where was that value actually coming from, and was it being handled safely wherever it ended up?

I recalled seeing a `preferred_category` field on the `/profile` form earlier in testing. That was a reasonable hypothesis to test — not yet a confirmed vulnerability.

### Chapter 02 — A Separate Finding Along the Way

Before testing injection, I logged in as a standard user (`alice`) and requested the same report URL — `/admin/second-order-report?user_id=1`. It worked.

![Standard user alice successfully loading an admin-only report](../evidence/07-novacart-second-order/02-bac-standard-user.png)

**This is a distinct, independent finding, not a byproduct of the injection:** a Broken Access Control issue where any authenticated user, regardless of role, can reach a report page that should be admin-only. It's tracked here as context for how I reached the page, but it stands on its own and should be remediated separately from the injection itself.

### Chapter 03 — Confirming Control Over the Query

I edited my own `preferred_category` on the `/profile` form to include a single quote:

```
electronics'
```

Reloading the report page returned *"No matching records found"* rather than a hard error — a single unmatched quote, if the value is interpolated into a `WHERE category = '...'` clause, often breaks the logic quietly rather than crashing outright, which is itself a soft signal worth following up on rather than dismissing.

![Profile field saved with a single-quote payload, triggering a quiet logic break on the report](../evidence/07-novacart-second-order/03-quote-saved.png)

To test for actual logic control, I saved a condition designed to always evaluate true:

```
x' OR '1'='1
```

Reloading the report returned every product across every category — 12 items total.

![Report returning all 12 products after the true-condition payload](../evidence/07-novacart-second-order/04-true-condition-all-products.png)

**What this proves:** the stored input is being concatenated directly into the SQL query that builds the report, and I have control over the query's filtering logic. This confirms the injection point and that it's exploitable (though the exact query structure remains inferred — see Chapter 05).

### Chapter 04 — Pulling the Credentials

With control over the filtering logic confirmed, the next step was UNION-based extraction. The report table displayed six visible columns (`Id`, `Name`, `Description`, `Category`, `Price`, `Released`), which gave a strong hint at the shape of the underlying `SELECT`.

I injected a UNION payload into the profile field itself — the six visible columns suggested a six-column `SELECT`, so the payload matched that count and guessed the `users` table name:

```sql
x' UNION SELECT id,username,password,role,1,1 FROM users--
```

**Result:** the report returned full credentials for every account in the system.

![Admin report dumping username/password/role for every account](../evidence/07-novacart-second-order/05-credential-dump.png)

*Credential values in this evidence image are redacted.*

**On the password format:** the values returned in this lab were stored and displayed as plaintext — readable directly in the response, with no hash-like encoding applied. This is confirmed from the actual response content, not assumed; if a future retest of this or a similar app shows fixed-length hex strings instead, that would need to be reported as password hash disclosure rather than plaintext disclosure, since the two have different severity implications.

> **Note:** Schema not independently verified — see Scope section below.

### Chapter 05 — An Anomaly Left Unexplained

During the true-condition test (`x' OR '1'='1`), the report returned one product marked `released = 0`.

If the underlying query were something like `WHERE category = '...' OR '1'='1' AND released = 1`, standard SQL operator precedence (`AND` binds before `OR`) should have filtered that unreleased item back out. It didn't — which means my inferred query structure in Chapter 03 is incomplete somewhere. I didn't inspect the application's source code to resolve this, so this stays documented as an open observation. I'm not presenting a query structure I can't actually confirm, and I'd rather leave this unresolved honestly than paper over it with a guess.

## Scope / What Was Not Done

- `sqlite_master` was not queried to independently confirm the schema — the column names used in the UNION payload were an educated guess that happened to work on the first attempt
- No write actions were attempted on the database
- The extracted credentials were not tested against other login endpoints to confirm they grant further access — this report treats credential disclosure as the confirmed impact, not account takeover

## Remediation

**Second-order SQL injection** — parameterization must happen at the point the stored value is *used*, not only when it's saved. Storing `preferred_category` safely means nothing if the report query later concatenates it directly:

```python
cursor.execute(
    "SELECT * FROM products WHERE category = ?",
    (stored_category,)
)
```

**Broken Access Control** — enforce authorization server-side on every protected route, not just the ones that look admin-facing in the URL:

```python
@app.route("/admin/second-order-report")
@login_required
@admin_required
def second_order_report():
    ...
```

**Password storage** — move off plaintext entirely. Use Argon2id, or a properly configured bcrypt implementation, so that even a full credential dump like this one doesn't directly expose usable passwords.

| Priority | Fix |
|---|---|
| **Critical** | Parameterize both the write (`/profile`) and the read (`/admin/second-order-report`) endpoints — the vulnerability lives at the read, regardless of how safely the value was stored |
| **Critical** | Enforce server-side authorization checks on `/admin/` routes — the fact that a standard user could reach the admin report at all is an independent flaw |
| High | Stop storing passwords in plaintext; hash them with Argon2id or bcrypt |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
