# Finding 05 — SQL Injection in Account Search Parameter via LIKE Clause (Error-Based Confirmation)

**Target:** NovaTrust Bank (local lab, Node.js/MySQL)
**Endpoint:** `GET /accounts/search`
**Parameter:** `q` (GET)
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** Not Scored (exploitation incomplete)

## Summary

The `q` parameter on the account search endpoint is concatenated directly into a `LIKE` clause without sanitization. A single quote triggers a raw MySQL syntax error, confirming the injection point. Further exploitation, however, was blocked by a `400 Bad Request` on every follow-up payload — most likely a URL encoding problem with the wildcard (`%`) character rather than a fix on the application's part. This finding is documented as **confirmed injectable, but unexploited** — and that distinction matters more than it might seem.

---

## 1. Discovery

Once authenticated — via the login bypass documented in [Finding 04](../novatrust-auth-bypass-writeup) — I found a "Find an account / payee" search box on the dashboard. Search fields are usually one of the first things worth testing on an authenticated surface, because they tend to build dynamic query logic around raw user input more loosely than a hardened login form does.

I sent a single quote to test for breakage:

```
GET /accounts/search?q=test'
```

The application answered with a raw SQL error that exposed a fragment of the query:

```
near '%' OR account_number LIKE '%test'%'' at line 3
```

That error alone was enough to reconstruct the shape of the query:

```sql
SELECT ... WHERE holder_name LIKE '%$q%' OR account_number LIKE '%$q%'
```

**What this proves:** the parameter is unsanitized and injectable. The detail worth flagging is that the application wraps the input in a `%` wildcard on both sides automatically — anything I send gets sandwiched between two percent signs before it ever reaches the `LIKE` clause. That's not a cosmetic detail; it's the thing any payload from here on has to account for.

## 2. Where Exploitation Stalled

Knowing the wildcard wrapping, I tried a standard boolean payload, closing out the wildcard and quote, then commenting out whatever followed:

```
GET /accounts/search?q=test%' AND 1=1--+
```

Every variation of this came back the same way: `HTTP/1.1 400 Bad Request`.

I didn't take that at face value as "the injection is blocked." A `400` means the request was rejected before it got anywhere near the database — most likely because a raw `%` in a URL query string is itself the start of percent-encoding. Sending `test%'` is, strictly speaking, invalid percent-encoding, and that's exactly the kind of malformed input that Express (or a WAF sitting in front of it) will reject at the HTTP layer rather than pass through. The error-based confirmation in step 1 already proved the SQL layer is vulnerable — this `400` is a transport-layer obstacle, not evidence the vulnerability isn't there.

## 3. Where I'd Pick This Back Up

I'm documenting this as an open thread rather than closing it out as a dead end. The next steps, if I return to this:

- **Double encoding** — send `%25%27` (which decodes to `%'`) so the request survives whatever is parsing it at the HTTP layer while still delivering the wildcard-and-quote break to the database
- **Traffic inspection** — use the proxy to pin down whether the `400` originates from Express's own request parser or from something sitting in front of it, since that changes what the actual fix needs to target

## Scope / What Was Not Done

- No boolean oracle was established on this parameter
- No data extraction or column counting was achieved
- The root cause of the `400 Bad Request` — HTTP-layer parsing versus a WAF block — was not isolated

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize the query using `?` placeholders (e.g. `LIKE CONCAT('%', ?, '%')`) so input can never alter the query structure |
| High | If `%` and `_` need to be treated as literal characters in the search term, escape them explicitly before parameterization |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
