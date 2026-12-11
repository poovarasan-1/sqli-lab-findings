# Finding 04 — A Login That Didn't Need a Password

**SQL Injection → Authentication Bypass | NovaTrust Bank**

A banking application's login page is supposed to be its first line of defense. Every user should have to prove their identity before touching financial information.

During an assessment of NovaTrust Bank, I discovered that this assumption didn't hold.

What initially looked like an ordinary login form began returning database syntax errors when I supplied unexpected input. That response revealed something more interesting than a broken form — the application was letting user-controlled data influence the structure of its own SQL query.

I followed that behavior further. The password verification condition could be bypassed entirely, and the application would hand out an authenticated session without ever checking the legitimate user's password.

The investigation eventually demonstrated unauthorized access to two different customer accounts.

This wasn't a weak password. It was a failure in the application's authentication logic, caused by SQL injection.

---

**Target:** NovaTrust Bank (local lab, Node.js/MySQL)
**Endpoint:** `POST /login`
**Parameter:** `username` (POST body)
**CWE:** CWE-89 (SQL Injection) / CWE-287 (Improper Authentication)
**CVSS 3.1:** 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

---

## The Investigation

### Chapter 01 — The Entry Point

Every investigation starts somewhere, and for a banking application, the login page is always the obvious first stop. It's the one place where the app explicitly asks a user to prove who they are — which also makes it the one place where an authentication *logic* failure has the highest possible impact.

I targeted `POST /login`, specifically the `username` field, with the straightforward intent of checking whether the form handled unexpected input safely before worrying about anything more advanced.

### Chapter 02 — The First Crack

One unexpected character changed everything.

The first test was deliberately simple: a single quote in the `username` field, paired with a password that looked plausible enough not to get dismissed as garbage input.

```
username=admin'&password=Password123!
```

The application answered with a raw MySQL syntax error:

```
near ''admin'' LIMIT 1' at line 1
```

![Initial request and the raw SQL syntax error it triggered](../evidence/04-novatrust-auth-bypass/01-syntax-error.png)

**What this revealed:**
- Input reached the SQL execution path untouched
- Database syntax information was exposed directly in the response
- The `username` parameter needed further investigation

### Chapter 03 — Understanding the Query

The problem wasn't the password. It was the query.

The doubled-quote pattern in the error (`''admin''`) was the real tell — my own quote had landed *inside* a string that was already quoted. Working backward from that, the underlying query had to look something like this:

```sql
SELECT * FROM accounts WHERE username = '$username' AND password = '$password' LIMIT 1
```

Single-quoted parameter, an `AND password = ...` check immediately after it, and a trailing `LIMIT 1`. That last detail mattered — anything I injected would need to account for whatever came after the injection point, or the query would still fail to execute cleanly.

> **Note:** This is a reconstructed query based on the observed database error and injection behavior. The application's backend source code was not independently verified.

**What I knew at this point:**
- `username` was reaching the SQL query unsanitized
- The database was returning syntax errors on malformed input
- The login mechanism appeared to use dynamically constructed SQL, not parameterized queries

**What I didn't know yet:**
- Whether the password condition could actually be bypassed
- Whether the application would issue a valid authenticated session as a result
- Whether another customer's account could be reached this way

**My next objective:** determine whether the query could be manipulated to skip password verification entirely, without ever knowing a real password.

### Chapter 04 — The Password Check Disappears

The application was no longer checking what it was supposed to check.

If the password check sits after the username in the query, the fix isn't to beat the password — it's to make sure the database never reaches that part of the query at all. A trailing comment does exactly that:

```
username=admin'--+&password=anything
```

The syntax error vanished. In its place: *"No such user."*

![Comment-truncated payload returning "No such user" instead of a syntax error](../evidence/04-novatrust-auth-bypass/02-comment-truncation-nouser.png)

That result mattered even though it wasn't a win yet. It confirmed the comment syntax had worked and the query was executing cleanly — the only reason it failed was that no account named `admin` exists in this particular database. The door was open. I just had the wrong name.

### Chapter 05 — Finding the First Account

A username exposed elsewhere in the application changed the outcome.

While poking around the unauthenticated pages, I'd noticed a real username surface in the app's own navigation bar: `alice.chen`. I swapped the payload to target her directly instead of blindly truncating:

```
username=admin' OR username='alice.chen'--+&password=anything
```

The response came back `HTTP/1.1 302 Found`, redirecting to `/accounts`.

![302 Found response redirecting to /accounts after the targeted payload](../evidence/04-novatrust-auth-bypass/03-redirect-302.png)

Following that redirect with the session cookie the server had just issued dropped me straight into Alice's dashboard — full visibility into her account balances: $12,487.50 and $92,156.00 across two accounts.

![Alice's authenticated dashboard showing live account balances](../evidence/04-novatrust-auth-bypass/04-alice-dashboard.png)

### Chapter 06 — Was It Just One Account?

One successful bypass wasn't enough.

A single login against a name I happened to spot in the nav bar could still be a fluke of that specific account, not proof the vulnerability generalizes. To show this breaks authentication as a *class* — not just for Alice — I needed to reach an account without naming it at all. An exclusion payload does that:

```
username=' OR username!='alice.chen'--+&password=anything
```

![Exclusion payload logging in as a different, unnamed account](../evidence/04-novatrust-auth-bypass/05-exclusion-payload-request.png)

This logged me in as `bob.martinez` instead — a user I had never referenced anywhere in testing, with his own pair of accounts fully visible: $3,894.00 and $32,000.00.

![Bob's authenticated dashboard, proving the bypass generalizes](../evidence/04-novatrust-auth-bypass/06-bob-dashboard.png)

The second successful bypass demonstrated that the vulnerability was not limited to a single account. The login query could be manipulated to authenticate as different users without supplying their passwords. The testing confirmed access to two accounts; access to every account was not individually verified.

### Chapter 07 — Pushing the Investigation Further

The next question was whether more database information could be extracted directly through this same endpoint.

I attempted to push past authentication bypass into full UNION-based extraction on the login query, hoping to pull additional data out in the same request. `ORDER BY` testing suggested a boundary somewhere around 16 columns, but every `UNION SELECT` I tried — from 1 up through 40 columns — failed with a "different number of columns" error. My best guess is a nested query or some context mismatch between what `ORDER BY` reports and what the actual `SELECT` returns, but I didn't chase it down further.

I'm documenting this honestly as an open item rather than overstating what I actually confirmed — the authentication bypass stands on its own regardless of whether this secondary extraction path ever gets resolved.

### Chapter 08 — The Damage and the Fix

The investigation ends with the actual security impact, not the payloads that got there.

**Scope / What Was Not Done:**
- UNION-based extraction on this endpoint was attempted but not achieved — documented above as an open item
- No write actions were attempted — no transfers, no edits; all testing was limited to read-only access to account dashboards

---

## Final Security Verdict

The assessment confirmed that the NovaTrust Bank login endpoint was vulnerable to SQL injection.

The vulnerability allowed an unauthenticated tester to manipulate the login query, bypass password verification, and obtain authenticated sessions associated with other users. Access was successfully validated against two different customer accounts, demonstrating that the issue was not limited to a single username.

**Confirmed findings:**
- SQL injection through the `username` parameter
- Password verification bypass
- Unauthorized access to Alice's account
- Unauthorized access to Bob's account
- Exposure of account balance information

**Unsuccessful or untested areas:**
- UNION-based extraction was attempted but not achieved
- Financial transfers were not attempted
- Account modification was not attempted

**Root Cause:** The application constructed SQL queries using untrusted user input instead of parameterized statements.

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize the login query — use `?` placeholders instead of concatenating strings |
| **Critical** | Move password verification out of SQL entirely. Fetch the user row by username, then compare the hashed password in application code (e.g. with bcrypt) |
| High | Suppress verbose SQL errors on the login page — the very first error here leaked the query's structure for free |

**Assessment conclusion:** a single improperly handled input parameter was sufficient to undermine the application's entire login security model.

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
