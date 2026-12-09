
# Methodology Note: Numeric Parameter Probing — Don't Assume Quoted Context

**Context:** Second solo lab (after VulnShop), practicing without guided help
**Core lesson:** Test the plainest version of a payload before a fancier one. An error means something is wrong — not specifically that you need a quote.

This is a methodology retrospective, not a finding. It documents a mistake I made and the corrected process, because the corrected process is the reusable part.

---

## What happened

Target: `127.0.0.1:5173/labs/sql-injection/risetama/publications/{id}`

| # | Payload sent | Result | What I believed at the time |
|---|---|---|---|
| 1 | `id="1AND 1=2--+"` | Syntax error | Thought this tested boolean logic |
| 2 | `id=1%20AND%201=1--+` | Still syntax error | Assumed quote context was needed |
| 3 | `id=1' AND 1=1--+` | Syntax error (`near '' AND 1=1--'`) | Assumed single quote was right |
| 4 | `id=1' AND 1=1-- ` (real space) | Still error | Assumed `+` wasn't decoding to space |
| 5 | `id=1' AND 1=1#` | Still error | Assumed comment style was the issue |
| 6 | `id=1') AND 1=1--+` | Still error | Assumed an extra wrapping paren existed |
| 7 | `id=1' OR '1'='1` | Still error | Assumed query had value used twice |
| 8 | **`id=1 AND 1=1`** (no quote, no comment) | **Clean, normal page** | — |
| 9 | **`id=1 AND 1=2`** (no quote, no comment) | **Clean "not found" message** | — |

Seven failed attempts before reaching the correct, simplest payload.

---

## Root cause of the mistake

### The actual mistake (made once, at step 1)

The first payload was `1AND 1=2--+` — **missing a space between `1` and `AND`**. MySQL saw `1AND` as one invalid token, not `1` followed by the keyword `AND`. This produced a syntax error that had **nothing to do with quoting** — it was a pure typo.

### Why the mistake compounded (steps 2–7)

After the first error, the natural next guess was: *"it's erroring, so maybe this field needs a quote to escape out of a string."* That was a reasonable hypothesis — but it was **never tested in isolation**. Instead of asking "does this field need a quote at all?" as its own simple yes/no question, the quote was bundled with `AND`, then with different comment styles, then with parentheses — each attempt adding complexity on top of an unconfirmed assumption.

**The core mistake: compounding unverified assumptions instead of testing one variable at a time.**

### Why it was a mistake, specifically

1. **The quote was never necessary.** The `id` parameter sits in a plain numeric/unquoted context (`WHERE id = $id`). Adding a `'` didn't reveal a hidden string context — it *created* a new syntax error by introducing an unmatched quote into a context that had none.
2. **Every subsequent "fix" was treating a symptom of the wrong theory.** Changing comment style, adding a paren, switching to OR-logic — none address "do I even need a quote," because that question was never isolated and tested.
3. **The error messages contained clues** — e.g. the consistent `''` (empty string) in every error was a signal about quote handling — but the leap made was "different comment/paren," not "maybe the quote itself is the unneeded element."

---

## What should have happened instead

Test **one isolated variable per request**, starting from the simplest possible case:
Step 1: id=1 → baseline, confirm normal behavior
Step 2: id=1' → test: does a bare quote alone break it?
Step 3: id=1" → test: does a bare double-quote alone break it?
Step 4: id=1) → test: is there a wrapping function/paren?
Step 5: id=1 AND 1=1 → test: does a bare boolean clause work with NO quote?
Step 6: id=1 AND 1=2 → compare against step 5


**Step 5 alone would have given the answer immediately** — no quote, no comment, just the raw boolean clause.

### The general principle

> When a compound payload (quote + keyword + comment) produces a confusing error, strip it back to its simplest possible form and retest — don't add more elements on top of an unconfirmed assumption.

Complexity should only be added *after* each individual piece has been confirmed necessary.

---

## Checklist: numeric-looking `id` parameter

When a parameter looks numeric (`?id=1`, `?id=42`), follow this exact order:

### Step 1 — Baseline
?id=1

text
Record the normal response exactly (content, length, status).

### Step 2 — Bare boolean test FIRST, before any quote
?id=1 AND 1=1
?id=1 AND 1=2

text
**The single most important habit to add.** If these behave differently (true = normal, false = different/error/not-found), the field is numeric/unquoted. Stop here and move to column-count discovery — don't add a quote "just in case."

### Step 3 — Only if Step 2 did NOT work cleanly, test a bare quote alone
?id=1'

text
If the error mentions a stray `'` left over, consistent with closing a string early, the context is quoted — proceed to step 4. If the error looks unrelated to quote-breaking, the issue is likely something else (different parameter, different endpoint logic, WAF interference).

### Step 4 — If quote context is confirmed, THEN combine with boolean
?id=1' AND 1=1--
?id=1' AND 1=2--

Only now add the comment, and only with a real decoded space (`%20` or verified `+` decoding) after `--`.

### Step 5 — Error-based check (parallel, can run anytime after baseline)
?id=1"
?id=1)
?id=1\

text
Run these regardless of boolean results — a different character can reveal a different wrapping structure that boolean testing alone won't show.

---

## Mistakes to specifically avoid going forward

1. **Don't assume quoted context just because an error appeared.** An error can come from a typo, a genuinely different cause, or an actual quote-context issue. Test the bare boolean clause (`AND 1=1` / `AND 1=2`, no quote) *before* assuming you need to escape a string.
2. **Don't stack multiple unverified elements into one payload.** If you haven't confirmed a quote is needed, don't also add `AND`, a comment, and a paren in the same request. Change **one thing at a time**.
3. **Don't ignore the exact wording of the error message.** `near '' AND 1=1--'` is literally telling you there's an unmatched empty string — a specific, readable clue that the quote you added is the source of the imbalance.
4. **Watch for typos in spacing** — `1AND` vs `1 AND` are completely different to the SQL parser. Always double-check there's a real space (or correctly-encoded `%20`/`+`) between every keyword and the value.
5. **Don't assume `+` always decodes to a space the same way everywhere** — a valid thing to question *once*, briefly, with a quick explicit `%20` test — not to spiral into testing three comment styles because of it.
6. **If several "fixes" in a row don't work, simplify.** After 2–3 failed variations of the same compound idea, strip the payload back to the most minimal test instead of adding a fourth variation.

---

## What this lab confirmed, correctly

- Risetama's `publications` endpoint has `id` in a **numeric, unquoted context** — same pattern as VulnShop.
- Confirmed boolean-based blind oracle:
id=1 AND 1=1 → normal publication page (TRUE)
id=1 AND 1=2 → "No publication found for id '...'" (FALSE)

- No comment terminator (`--`/`#`) was necessary — there's no trailing clause after `id` in this query.
- Column count: 7 (via clean `ORDER BY 1`–`7`, error at `8`, MySQL error `1054`).
- Reflected columns: **2** (title) and **7** (secondary text) — confirmed via `database()` rendering `risetama` in both.
- Schema: single table `publications` (verified via `COUNT(*) FROM information_schema.tables` = 1).
- Columns: `author, body, category, id, published_date, summary, title` — no sensitive data in this schema.

---

## One-line summary to remember

**"Test the plainest version of a payload before you test a fancier one — an error means something is wrong, not specifically that you need a quote."**
