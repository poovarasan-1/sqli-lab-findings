# Finding 03 — Boolean-Based Blind SQL Injection in Path Parameter

**Target:** Risetama (local PHP/MySQL lab)
**Endpoint:** `GET /labs/sql-injection/risetama/publications/{id}` (path parameter)
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** 5.3 (Medium) — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

## Overview

The `id` path parameter is vulnerable to Boolean-based blind SQL injection. The context is numeric and unquoted, with no trailing SQL clause after the parameter — meaning no comment termination was required to neutralize the rest of the query.

---

## 1. Confirmation

Tested a bare boolean payload with no quotes or comments.

```
.../publications/1 AND 1=1
```
**Result:** Normal publication page rendered. (**TRUE** condition)

```
.../publications/1 AND 1=2
```
**Result:** Page returned `No publication found for id '...'`. (**FALSE** condition)

> **Note:** This was reached after an initial incorrect assumption that the parameter was string-based. See methodology note linked in the repo.

## 2. Column Count & Schema Enumeration

**Column count** — discovered via incremental `ORDER BY`:

```
ORDER BY 7   → clean
ORDER BY 8   → Error 1054: Unknown column '8' in 'order clause'
```

**Result: 7 columns.**

**Reflection points** — identified using `database()`:
- **Column 2** → rendered as the main page title
- **Column 7** → rendered as smaller secondary text

Both returned the database name: `risetama`

**Table enumeration** — used `GROUP_CONCAT(table_name)` from `information_schema.tables`:

**Result: only 1 table — `publications`.** Verified this wasn't a truncation artifact by cross-checking `COUNT(*)`, which also returned `1`.

**Column enumeration for `publications`:**
```
author, body, category, id, published_date, summary, title
```

## Scope / What Was Not Done

- No actual row data was extracted from the `publications` table — only schema metadata was enumerated
- No sensitive data exists in this schema (it holds editorial content, not credentials); the CVSS confidentiality impact is therefore scored as **Low (C:L)**

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterize the query (prepared statements) |
| High | Cast the `id` parameter to an integer before processing, since it should only ever be a numeric ID |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
