# Finding 06 — Insecure Direct Object Reference (IDOR) in Account Viewing Endpoint

**Target:** NovaTrust Bank (local lab, Node.js/MySQL)
**Endpoint:** `GET /accounts/{id}`
**Parameter:** `id` (path segment)
**CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key)
**CVSS 3.1:** 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

## Summary

The `/accounts/{id}` endpoint has no server-side authorization check. While authenticated as a low-privilege user, simply substituting the `id` path parameter is enough to read another user's detailed account information and transaction history. This is a textbook Insecure Direct Object Reference (IDOR).

---

## 1. Discovery

Authenticated as `alice.chen` — whose legitimate accounts sit at `/accounts/1` and `/accounts/2` — I navigated to an account detail page and noticed the URL was built from a plain sequential integer rather than anything harder to guess.

With no hash, token, or UUID protecting the object reference, the obvious next test was horizontal privilege escalation: incrementing the ID to request an account that doesn't belong to the logged-in session.

```
GET /accounts/5
```

**Result:** The application returned a full account dashboard belonging to **Carol Singh** (`carol.singh`), including her checking account details and a balance of **$6,550.00**.

## 2. Confirming the Scope

One account slipping through could be an isolated misconfiguration rather than a systemic flaw, so I tested a second sequential ID before drawing a conclusion.

```
GET /accounts/6
```

**Result:** The application returned account details for **David Okafor** (`david.okafor`) — his checking account and a balance of **$18,902.00**.

**What this proves:** there's no check anywhere verifying that the requested account ID actually belongs to the authenticated session. Any logged-in user can read any other user's account details just by guessing or enumerating the ID — this isn't one account with a bad permission flag, it's the endpoint itself missing the check entirely.

## 3. Secondary Impact: Information Leakage

While reviewing the transaction histories of the accounts I'd already accessed, I noticed that transaction counterparties exposed additional account numbers belonging to other users (e.g. `4002-5588-0001`, `4002-3315-0001`).

That closes the loop on this finding in a worse way than sequential guessing alone would: an attacker doesn't even need to enumerate IDs blindly. Valid account numbers can be harvested directly out of the transaction logs of whichever accounts are already compromised, and used to pivot further into the user base.

## Scope / What Was Not Done

- No write access (transfers, edits, or deletions) was attempted against another user's account — all testing was read-only
- Only a small number of IDs were manually tested to confirm the vulnerability; a full enumeration of the account ID space was not performed
- This is an authorization flaw, not an injection flaw — no SQLi payloads were used to achieve this result

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Implement strict server-side authorization checks — every account request must verify the requested `id` actually belongs to the authenticated session |
| High | Use indirect object references (mapping a user's session to their specific account IDs) instead of exposing raw, sequential database IDs in the URL |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
