# Blind SQL Injection (Boolean & Time-Based) — VulnShop Product Page

**Target:** VulnShop (local lab, PHP/MySQL)
**Endpoint:** `GET /product.php`
**CWE:** CWE-89 (SQL Injection)
**CVSS 3.1:** 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

## Summary

While the `id` parameter is vulnerable to UNION-based extraction (see [Finding 01](01-vulnshop-union.md)), a realistic attacker must also be able to extract data when the application does **not** reflect query results directly on the page. This finding demonstrates two distinct blind extraction techniques on the same parameter: **Boolean-based blind** and **Time-based blind**.

This proves the vulnerability is exploitable even if the application's output rendering changes or error messages are suppressed.

---

## 1. Boolean-Based Blind Confirmation

Blind boolean injection relies on asking the database a True/False question and observing a difference in the page's behavior.

```sql
?id=2 AND 1=1
```
**Result:** Page rendered product #2 normally. (**TRUE** condition)

![Boolean TRUE condition — product rendering normally](../evidence/02-vulnshop-blind-techniques/01-boolean-true.png)

```sql
?id=2 AND 1=2
```
**Result:** Page returned an empty state / "Product not found". (**FALSE** condition)

![Boolean FALSE condition — empty state returned](../evidence/02-vulnshop-blind-techniques/02-boolean-false.png)

**What this proves:** The database evaluates the appended logic. Because TRUE matches the baseline and FALSE breaks it, this gives a reliable oracle for extracting data one character at a time.

## 2. Extracting Data Character-by-Character

With a working boolean oracle, data extraction is possible by asking about specific characters of a target string. Tested the first letter of the database name (known to be `vulnshop`):

```sql
?id=2 AND SUBSTRING(database(),1,1)='v'
```
**Result:** Page rendered normally (**TRUE** — first letter is `v`)

![SUBSTRING TRUE — confirming the first letter is 'v'](../evidence/02-vulnshop-blind-techniques/03-substring-true-v.png)

```sql
?id=2 AND SUBSTRING(database(),1,1)='x'
```
**Result:** Empty state returned (**FALSE** — first letter is not `x`)

![SUBSTRING FALSE — confirming the first letter is not 'x'](../evidence/02-vulnshop-blind-techniques/04-substring-false-x.png)

**What this proves:** Though slow manually, this process can be automated to binary-search every character of every table and column — extracting the entire database without ever seeing a SQL error or a reflected data field.

## 3. Time-Based Blind Confirmation

Time-based injection is the fallback for when an application returns the identical response for both TRUE and FALSE conditions (e.g. a generic "Success" page regardless of query logic). Instead of relying on visual differences, the database is forced to pause execution if the condition is met — using MySQL's `SLEEP()`.

```sql
?id=2 AND IF(1=1, SLEEP(5), 0)
```
**Result:** Request hung for ~5 seconds before the page loaded.

![Time-based TRUE — ~5 second response time confirming conditional SLEEP](../evidence/02-vulnshop-blind-techniques/05-timebased-true-sleep.png)

```sql
?id=2 AND IF(1=2, SLEEP(5), 0)
```
**Result:** Page loaded instantly (baseline time).

![Time-based FALSE — instant response, baseline comparison](../evidence/02-vulnshop-blind-techniques/06-timebased-false-baseline.png)

**What this proves:** The database executes `SLEEP()` conditionally — response time becomes the exfiltration channel. Heavily used in real-world engagements against fully blind targets, though noisier and slower than boolean-based extraction.

## Scope / What Was Not Done

- No data was modified — every request was read-only
- Automated tools (e.g. SQLMap) were **not** used for these steps; all confirmations were done manually to build a clear understanding of the underlying mechanics

## Remediation

| Priority | Fix |
|---|---|
| **Critical** | Parameterized queries / prepared statements — closes the entire vulnerability class (blind or not) |
| High | Suppress raw SQL errors in production (prevents initial error-based discovery) |
| Medium | Rate limiting or WAF rules to detect and block anomalous conditional logic (`SLEEP()`, repeated `SUBSTRING` checks) |

---
*Disclosed in a local lab environment. No production systems or real user data were involved.*
