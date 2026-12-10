# Finding 03 — Boolean-Based Blind SQL Injection in Path Parameter

**Target:** Risetama (local PHP/MySQL lab)
**Endpoint:** `GET /labs/sql-injection/risetama/publications/{id}` (path parameter)
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** 5.3 (Medium) — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

## Summary

The `id` path parameter is vulnerable to Boolean-based blind SQL injection. The context is numeric and unquoted, with no trailing SQL clause after the parameter — meaning no comment termination was required to neutralize the rest of the query.

---

## How I Found It

I was browsing Risetama's publications after wrapping up testing on a different lab, and noticed the `id` sat directly in the URL path rather than as a query string parameter — `/publications/{id}` instead of `/publications?id=`. That's a different injection context than what I'd been testing on VulnShop, so I didn't want to assume it would behave the same way. Rather than jumping straight to quote-breaking payloads, I started with the plainest possible test: a bare boolean condition, no quotes, no comments, appended directly after the numeric ID.

```
.../publications/1 AND 1=1
```

The page rendered completely normally — a real publication, "Navigating Indonesia's Personal Data Protection Law," loaded as if nothing unusual had been sent at all.

![TRUE condition — publication rendering normally](../evidence/03-risetama-boolean/01-boolean-true.png)

That alone wasn't enough to call it confirmed, though. A page rendering fine could just mean the extra text was silently ignored, not that it was being evaluated as SQL logic. I needed to see it break.

```
.../publications/1 AND 1=2
```

This time the page returned *"No publication found for id '1 AND 1=2'."*

![FALSE condition — no publication found](../evidence/03-risetama-boolean/02-boolean-false.png)

That's the confirmation. The database is genuinely evaluating `AND 1=2` as part of the query — it's not being treated as a literal string, and it's not being stripped out. The parameter sits in a numeric, unquoted context, which also explains why I didn't need a comment (`--`) to clean up a trailing clause the way I did on VulnShop — there's nothing after the injection point to truncate.

> **Note:** My first instinct here was actually to assume this was a string-based parameter and reach for a quote-breaking payload, since that's the context I'd been testing against elsewhere. It didn't behave that way at all, and switching to a bare numeric test is what actually got me the first real signal. Worth remembering: test the plainest payload first rather than carrying assumptions from a different target into a new one.

## Mapping the Query — Column Count

With a working boolean oracle confirmed, the next step was figuring out the shape of the underlying query. I walked `ORDER BY` upward from a known-safe number.

```
.../publications/1 ORDER BY 7
```

Clean — no error, page loads normally.

![ORDER BY 7 — clean response](../evidence/03-risetama-boolean/03-orderby-7-clean.png)

```
.../publications/1 ORDER BY 8
```

This one broke: *"No publication found for id '1 ORDER BY 8'."* — the same "not found" wrapper the application uses for any invalid query, which told me `ORDER BY 8` itself was what triggered the failure, not a coincidence.

![ORDER BY 8 — error triggered](../evidence/03-risetama-boolean/04-orderby-8-error.png)

**Seven columns.** The boundary sits cleanly between 7 (fine) and 8 (breaks).

## Finding the Reflection Point

Next I needed to know which column(s) actually get rendered on the page, so I could inject real data into the right slot. I tried a UNION payload with `database()` sitting in one of the seven positions:

```sql
UNION SELECT 1,database(),3,4,5,6,7
```

The page rendered `risetama` directly into the publication list — confirming not just the database name, but exactly where injected content shows up on the rendered page.

![Database name 'risetama' reflected on the page](../evidence/03-risetama-boolean/05-database-reflection.png)

## Pulling the Schema

With a confirmed reflection point, I moved to enumerating what's actually in the database, starting with the tables:

```sql
UNION SELECT 1,GROUP_CONCAT(table_name),3,4,5,6,7
FROM information_schema.tables WHERE table_schema=database()
```

The result rendered cleanly as a single word: `publications`. Just one table.

![Table enumeration — only 'publications' returned](../evidence/03-risetama-boolean/06-table-enumeration.png)

I didn't want to take "one table" at face value without checking it wasn't an artifact of `GROUP_CONCAT` getting truncated the same way it had on a different lab earlier — so I cross-checked with a `COUNT(*)` against the same `information_schema` query, which also came back as `1`. One real table, not a cut-off list.

With the table confirmed, I pulled its column list the same way:

```sql
UNION SELECT 1,GROUP_CONCAT(column_name),3,4,5,6,7
FROM information_schema.columns WHERE table_name='publications'
```

This came back with the full column list rendered directly on the page: `author, body, category, id, published_date, summary, title`.

![Column enumeration — full column list for 'publications'](../evidence/03-risetama-boolean/07-column-enumeration.png)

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
