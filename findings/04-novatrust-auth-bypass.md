# Finding 04 — SQL Injection to Authentication Bypass (NovaTrust Bank Login)

**Target:** NovaTrust Bank (local lab, Node.js/MySQL)
**Endpoint:** `POST /login`
**Parameter:** `username` (POST body)
**CWE:** CWE-89 (SQL Injection) / CWE-287 (Improper Authentication)
**CVSS 3.1:** 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

## Summary

The `username` field on the login endpoint is concatenated directly into a SQL query. By injecting a comment payload (`--`), it's possible to truncate the query and strip the password check entirely — letting an attacker authenticate as any known user without ever knowing their password.

---

## How I Found It

Login forms are one of the first things I probe on any target, because the query behind them almost always follows the same shape: pull a row by username, check the password, log you in. I started with the simplest possible test — a single quote in the `username` field, with a password that looked plausible enough not to get flagged as garbage input:

```
username=admin'&password=Password123!
```

The app answered with a raw MySQL syntax error:

```
near ''admin'' LIMIT 1' at line 1
```

That doubled-quote pattern (`''admin''`) was the tell — my own quote had landed inside a string that was *already* quoted. Working backward from that, the underlying query had to look something like this:

```sql
SELECT * FROM accounts WHERE username = '$username' AND password = '$password' LIMIT 1
```

Single-quoted parameter, an `AND password = ...` check right after it, and a `LIMIT 1` tacked on the end. That `LIMIT 1` detail mattered — I'd need to deal with it, or whatever came after my injection point, before anything I added would run cleanly.

## Cutting the Query Short

If the password check sits after my username in the query, I don't need to beat the password — I just need to make sure the database never gets to that part. A trailing comment does exactly that:

```
username=admin'--+&password=anything
```

The syntax error vanished. In its place: *"No such user."*

That told me something useful even though it wasn't a win yet — the comment syntax had worked, and the query was executing cleanly. The only reason it failed was that there's no account called `admin` in this particular database. The door was open; I just had the wrong name.

## Finding the Right Name

I didn't have to guess for long. The app's own navigation bar, once I poked around the unauthenticated pages, surfaced a real username: `alice.chen`. I swapped the payload to target her directly instead of truncating blindly:

```
username=admin' OR username='alice.chen'--+&password=anything
```

The response came back `HTTP/1.1 302 Found`, redirecting to `/accounts`. Following that redirect with the session cookie the server had just handed me dropped me straight into Alice's dashboard — full visibility into her account balances, $12,487.50 and $92,156.00 across two accounts.

## Proving It Wasn't a Fluke

One successful login against a name I happened to spot in the nav bar isn't a finding by itself — it could be a one-off quirk of that specific account. To show this actually breaks authentication as a *class*, not just for Alice, I needed to log into an account without naming it at all. An exclusion payload does that:

```
username=' OR username!='alice.chen'--+&password=anything
```

This logged me in as `bob.martinez` instead — a user I had never referenced, with his own pair of accounts ($3,894.00 and $32,000.00) fully visible.

That's the real finding: this isn't "Alice's account is broken," it's "the login query itself trusts attacker input to decide who you are." Any account on the system is reachable this way.

## What I Tried and Couldn't Get Working

I attempted to push past authentication bypass into a full UNION-based extraction on this same endpoint, hoping to pull additional data straight out of the login query. `ORDER BY` testing suggested a boundary somewhere around 16 columns, but every `UNION SELECT` I tried — from 1 up through 40 columns — failed with a "different number of columns" error. My best guess is a nested query or some context mismatch between what `ORDER BY` reports and what the actual `SELECT` returns, but I didn't chase it down further. Leaving this as an open item rather than overstating what I actually confirmed.

## Scope / What Was Not Done

- UNION-based extraction on this endpoint was attempted but not achieved — documented above as an open item, not a confirmed finding
- No write actions were attempted — no transfers, no edits; all testing was limited to read-only access to account dashboards

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize the login query — use `?` placeholders instead of concatenating strings |
| **Critical** | Move password verification out of SQL entirely. Fetch the user row by username, then compare the hashed password in application code (e.g. with bcrypt) |
| High | Suppress verbose SQL errors on the login page — the very first error here leaked the query's structure for free |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
