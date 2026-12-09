# Finding 08 — SQL Injection to Authentication Bypass (NovaCart Login)

**Target:** NovaCart Academy Store (local lab, Python/Flask + SQLite)
**Endpoint:** `POST /login`
**Parameter:** `username` (POST body)
**CWE:** CWE-89 (SQL Injection) / CWE-287 (Improper Authentication)
**CVSS 3.1:** 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

## Summary

The `username` field on the login endpoint is vulnerable to SQL injection, allowing authentication bypass. By understanding how the backend builds its SQLite query — and how a secondary application-level password check sits behind it — it's possible to log in as any user without knowing their password, including the administrator.

---

## 1. Discovery & Fingerprinting

I started by capturing a baseline failed login response, then tested for injection with a classic boolean payload in the password field:

```
username=alice&password=' OR '1'='1' --
```

**Result:** `302 Found` with a session cookie — but I was logged in as `user_id=1` (the admin), not `alice`.

**What this proves:** the injection worked, but `' OR '1'='1'` matches the *first* row the database returns, not necessarily the user I named. That's a useful distinction — a true condition gives you *a* valid session, not necessarily the one you asked for.

Before going further, I wanted to confirm which database engine I was dealing with. I tried `SLEEP(5)` (MySQL-specific) and `pg_sleep(5)` (PostgreSQL-specific) — both failed instantly, ruling those out. I then tried a SQLite-specific heavy query to both fingerprint the engine and target a specific account at the same time:

```
username=alice' AND (SELECT COUNT(*) FROM sqlite_master A, sqlite_master B, sqlite_master C) --&password=wrongpassword
```

**Result:** the query executed and logged me into `alice`'s account (`user_id=2`).

**What this proves:** the database is SQLite — the backend accepted the SQLite-specific system table (`sqlite_master`) and ran the subquery cleanly, which also meant I could now target a specific user rather than whichever row happened to come first.

## 2. The Minimal Bypass

With the engine confirmed as SQLite, and knowing the `--` comment successfully truncates whatever comes after it, I tried the simplest possible payload directly against the admin account:

```
username=admin'--&password=anything
```

**Result:** successful login as the administrator.

**What this proves:** the comment removes the password condition from the query entirely. Authentication collapses down to a username-only match — full administrative access, no password required.

## 3. A Detail Worth Flagging: There's a Secondary Password Check

Earlier in testing, I noticed something that didn't fit the simple picture: sending `username=' OR '1'='1&password=wrong` returned an *"Incorrect password"* error instead of logging me in.

That's an important tell. It means the application isn't relying purely on the SQL query to decide who's authenticated — it's likely fetching the user row via SQL first, then running a *separate* password verification step in application code (hashing the submitted password and comparing it against a stored hash).

The `--` payload works around this entirely, not by beating that secondary check, but by removing the password condition from the SQL query before the secondary check ever gets a chance to run. The bypass happens one layer earlier than the password logic itself.

## Scope / What Was Not Done

- Did not attempt to log in as every account in the table — only `alice` (via the heavy query) and `admin` (via the minimal payload) were confirmed
- The password field was not tested for injection independently of the username field

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize the login query so username input can never alter query logic |
| **Critical** | Ensure the password check can't be bypassed structurally — fetch the user by username, then verify the password in application code against a securely hashed value |
| High | Suppress verbose SQL errors to prevent database fingerprinting and query structure leakage |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
