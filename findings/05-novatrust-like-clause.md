# Finding 05 — SQL Injection in Account Search Endpoint (Account and Credential Hash Disclosure)

**Target:** NovaTrust Bank (local lab, Node.js/MySQL)
**Endpoint:** `GET /accounts/search`
**Parameter:** `q` (GET)
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** 7.7 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

*(Confidentiality impact is High, based on the account and credential data actually extracted. Integrity impact is scored None — no modification, deletion, or write action was demonstrated, and read access alone doesn't establish an integrity impact just because the underlying flaw is SQL injection.)*

## Executive Summary

The account search endpoint (`/accounts/search`) is vulnerable to SQL injection through its `q` parameter. Any authenticated user — not just administrators — can manipulate the underlying `LIKE` query to bypass its intended search logic and return data it was never meant to expose.

Exploitation confirmed two distinct impacts:

- **Account data disclosure** — a single payload returned all 11 account rows in the system, including two internal/operational accounts ("Internal Audit Team", `finance_audit`) that should not be reachable through a customer-facing search feature.
- **Credential disclosure** — a UNION-based extraction pulled the full `users` table schema and then dumped all 8 usernames and their MD5 password hashes.

Schema enumeration also revealed additional sensitive columns (`ssn`, `reset_token`, `reset_expires`) present in the `users` table. These were not individually extracted in this engagement, but their presence confirms the same injection point has a direct path to further PII and account-recovery data if exploited further.

Root cause: unsanitized, string-concatenated user input in a `LIKE` clause, combined with a database account that has broader read access than the search feature requires.

---

## The Investigation

### Chapter 01 — A New Surface

Once authenticated — via the login bypass documented in [Finding 04](04-novatrust-auth-bypass.md) — I found a "Find an account / payee" search box on the dashboard. Search fields are usually one of the first things worth testing on an authenticated surface, because they tend to build dynamic query logic around raw user input more loosely than a hardened login form does.

### Chapter 02 — The Break

I sent a single quote to test for breakage:

```
GET /accounts/search?q=test'
```

The application answered with a raw SQL error exposing a fragment of the query:

```
near '%' OR account_number LIKE '%test'%'' at line 3
```

![Single-quote test triggering a raw SQL error](../evidence/05-novatrust-like-clause/01-error-disclosure.png)

That error alone was enough to reconstruct the shape of the query:

```sql
SELECT ... WHERE holder_name LIKE '%$q%' OR account_number LIKE '%$q%'
```

> **Note:** This is a reconstructed query based on the observed database error and injection behavior. The application's backend source code was not independently verified.

**What this proves:** the parameter is unsanitized and injectable, and the application wraps the input in a `%` wildcard on both sides automatically before it ever reaches the `LIKE` clause.

### Chapter 03 — A Wall That Wasn't Real

Knowing the wildcard wrapping, I tried a standard boolean payload, adding my own `%` to close it out, then commenting out whatever followed:

```
GET /accounts/search?q=test%' AND 1=1--+
```

Every variation of this came back `HTTP/1.1 400 Bad Request`.

![Raw payload with an unencoded % triggering a 400 Bad Request](../evidence/05-novatrust-like-clause/02-400-bad-request.png)

I didn't take that at face value as "the injection is blocked." I hadn't independently confirmed the exact rejection point, but the behavior was consistent with malformed URL percent-encoding being rejected before normal route processing: a raw `%` not followed by two valid hex digits is invalid percent-encoding on its own, and `test%'` fits that pattern. The error in Chapter 02 had already proven the SQL layer was vulnerable; this `400` looked like a transport-layer artifact rather than evidence the injection didn't work.

There was also a second mistake hiding in the same payload, which only became clear later: I didn't need to add my own `%` at all. The application already wraps the input in wildcards automatically — adding a second one was redundant and was itself contributing to the broken encoding.

**What I knew at this point:**
- The parameter is injectable, confirmed by the error-based response in Chapter 02
- The `400` was happening before I got any SQL-level response back

**What I didn't know yet:**
- Whether proper percent-encoding alone would be enough to get a working payload through

### Chapter 04 — Getting Past the Wall

Properly percent-encoding the quote and space — `%27` for `'`, `%20` for the space — and dropping the redundant `%` got a clean request through:

```
GET /accounts/search?q=test%27%20AND%201=1--+
GET /accounts/search?q=test%27%20AND%201=2--+
```

Both returned `HTTP/1.1 200 OK`. Properly encoding the input resolved the earlier `400` response. But both of these requests also returned an empty results table — no difference between the TRUE and FALSE condition.

That wasn't the injection failing — it was operator precedence working against me. The reconstructed query is:

```sql
WHERE holder_name LIKE '%test%' OR account_number LIKE '%test%' AND <condition>
```

Because `AND` binds tighter than `OR`, this is actually evaluated as:

```sql
WHERE holder_name LIKE '%test%' OR (account_number LIKE '%test%' AND <condition>)
```

The first branch (`holder_name LIKE '%test%'`) is false on its own — `test` doesn't match any real holder name. My injected condition was only ever reachable through the second branch, which required `account_number LIKE '%test%'` to also be true before my `AND` condition could matter at all. Since neither `LIKE` branch matched real data, both the TRUE and FALSE variants of my injected condition returned nothing — the condition itself was never actually being evaluated in a way that could change the result. My appended logic didn't override the first `OR` branch; it was just trapped behind a second branch that was already false.

### Chapter 05 — The Real Oracle

Switching from `AND` to `OR` makes the injected condition the only thing that decides whether rows come back, instead of being trapped behind an already-false clause:

```
GET /accounts/search?q=x%27%20OR%201=1--+
```

The result: every account row returned, rendered directly into the page.

![OR-based payload returning every account row in the table](../evidence/05-novatrust-like-clause/03-full-dump-or1equals1.png)

Eleven rows came back — real customer accounts (Alice Chen, Robert Martinez, Carol Singh, David Okafor, Eva Lindström, Julie Morgan), and two accounts that don't belong in a customer search result at all: an "Internal Audit Team" account holding $1,000,000, and an unlabeled `noname` account. Those two are worth flagging separately — this endpoint exposes internal/operational account records to any authenticated customer, not just other customers' financial data.

### Chapter 06 — From Row Dump to Credential Dump

A row dump through `OR 1=1` is serious on its own, but I wanted to know whether this same injection point could reach beyond the `accounts` table entirely. I tried a `UNION SELECT` against a guessed `users` table:

```
x' UNION SELECT username,password,role FROM users--
```

This came back with a SQL error: `Unknown column 'password' in 'field list'`. The initial UNION attempt failed because `password` was not a valid column in the queried table — the error on its own didn't yet prove the table existed, just that the database got far enough to complain about a specific column. Rather than guess column names further, I used the database's own metadata to confirm the schema directly:

```sql
x' UNION SELECT column_name,2,3 FROM information_schema.columns WHERE table_name='users'--
```

![information_schema query revealing the full users table column list](../evidence/05-novatrust-like-clause/04-schema-enumeration.png)

This confirmed the `users` table and exposed its full column list: `address, avatar_url, dob, email, full_name, id, mfa_enabled, otp_attempts, password_md5, phone, profile_json, reset_token, reset_expires, role, ssn, username`.

Several of these columns — `ssn`, `reset_token`, `reset_expires` — are sensitive fields identified during this schema enumeration. They were not individually extracted, and their presence in the schema should be read as a risk identified, not as confirmed data exposure.

With the correct column name in hand, I pulled the actual credential set:

```sql
x' UNION SELECT username,password_md5,role FROM users--
```

![Full username and MD5 password hash dump for every account](../evidence/05-novatrust-like-clause/05-credential-dump.png)

**Result:** all 8 accounts, every username, every MD5 password hash — including `finance_audit`, another internal account with no apparent reason to be reachable through a customer-facing search box.

> **Note on hashes:** the extracted values are consistent with MD5 output length (32 hex characters). This is a format observation only — the hashing algorithm was not independently confirmed, and the hashes were not cracked.

## Scope / What Was Not Done

- Password hashes were not cracked or brute-forced
- `ssn`, `reset_token`, and `profile_json` columns were identified in the schema but not individually extracted
- No write actions were attempted — all testing remained read-only

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize the search query using `?` placeholders (e.g. `LIKE CONCAT('%', ?, '%')`) — this single fix closes the entire finding |
| **Critical** | Apply least-privilege database accounts for the application layer — a search feature should never have read access to `users.password_md5`, `users.ssn`, or `users.reset_token` |
| High | Remove or properly isolate internal/operational accounts (`finance_audit`, "Internal Audit Team") from any table reachable by customer-facing queries |
| High | Stop storing passwords as unsalted MD5; move to a salted, slow algorithm (bcrypt/Argon2id) |

## Final Security Verdict

**Confirmed:**
- SQL injection in the `q` parameter of `/accounts/search`
- Unauthorized disclosure of 11 account rows, including two internal/operational accounts not meant for customer-facing exposure
- Full credential extraction — 8 usernames and their password hashes — via UNION-based access to the `users` table
- Schema enumeration of `users`, revealing additional sensitive columns (`ssn`, `reset_token`, `reset_expires`, `mfa_enabled`)

**Not confirmed:**
- Extraction of actual SSN or reset-token values — identified in the schema, not extracted
- Any write, modification, or deletion capability — this finding demonstrates read-only confidentiality impact only
- Cracking or validation of the extracted password hashes

---
*Disclosed in a local lab environment. No production systems or real user data were involved. Hash values shown in evidence are from fictional lab accounts only.*
