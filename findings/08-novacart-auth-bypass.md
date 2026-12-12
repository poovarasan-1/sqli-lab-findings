# Finding 08: SQL Injection in Login Form Leading to Authentication Bypass

**Target:** NovaCart Academy Store — `http://127.0.0.1:5000`
**Component:** `/login` endpoint
**Status:** Confirmed (authentication bypass + admin dashboard access + user data disclosure)

---

## Summary

I tested the `/login` endpoint of the NovaCart Academy Store training application. Submitting the payload `username=alice&password=' OR '1'='1' --` resulted in the server issuing a new session cookie associated with `user_id=1`. I confirmed this session was treated as the `admin` account (`/profile`), and that it had read access to the admin dashboard (`/admin`), a full user account directory (`/admin/users`), and per-user report data (`/admin/second-order-report`) — all without supplying valid admin credentials.

---

## Environment and Scope

- **Target:** `http://127.0.0.1:5000` (loopback / localhost only — all testing in this report was performed against this address; no testing was done against any network-exposed instance)
- **Environment type:** NovaCart Academy Store — a GitHub-hosted intentionally vulnerable training lab. The application's own homepage states: *"Academy Lab — Local educational environment. Intentionally vulnerable. Do not deploy publicly."*
- **Tools used:** Caido (request capture/replay), browser (Chromium-based, per captured `User-Agent`) for manual verification attempts

---

## Steps to Reproduce

1. As a baseline, sent a legitimate login request using one of the demo credential pairs listed on the application's own homepage (`username=alice&password=password123`). Received a `302 FOUND` response with:
   ```
   Set-Cookie: user_id=2; Path=/
   Set-Cookie: session=eyJyb2xlIjoic3R1ZGVudCIsInVzZXJfaWQiOjIsInVzZXJuYW1lIjoiYWxpY2UifQ.ax0prA.8xK9ccTr-2BNofAFLxlnXj2lfck; HttpOnly; Path=/
   ```
   Base64-decoding the first segment of this token (the portion between the start and the first `.`) yields `{"role":"student","user_id":2,"username":"alice"}` — confirming that, under a normal login, the cookie's `user_id`, `username`, and `role` fields correctly reflect the authenticated account (`alice`, `user_id=2`, role `student`). This serves as the baseline for comparison against the bypass below. (Note: this is a correct-credential login, not a failed-login attempt — no wrong-password attempt was captured; see Limitations.)

   `![Baseline login as alice — 302 response with decoded session cookie](../evidence/08-novacart-auth-bypass/01-baseline-login-alice.png)`

2. Sent the following request to `/login`:
   ```
   POST /login HTTP/1.1
   Host: 127.0.0.1:5000
   Content-Type: application/x-www-form-urlencoded
   Cookie: user_id=2; session=eJyrVirKz0lVslJKTMnNzFPSUSotTi2Kz0xRsjKEsPMScxHStQBzLw-T.ax0N2g.W4K6TxVPNgaY0iL3eHv-_vWSHAw

   username=alice&password=' OR '1'='1' --
   ```
   Received a `302 FOUND` response with new cookies:
   ```
   Set-Cookie: user_id=1; Path=/
   Set-Cookie: session=.eJyrVirKz0lVslJKTMnNzFPSUSotTi2Kz0xRsjKEsPMScxHStQBzLw-T.ax0W6A.fKaJfw2RNB2z5CouW6R9BwtgkYs; HttpOnly; Path=/
   ```
   This is in clear contrast to the baseline in step 1: the submitted username was `alice`, but the resulting cookie is `user_id=1` (not `user_id=2`), and the payload format differs from the plain-JSON baseline token (this one is prefixed with a `.`, indicating a compressed/longer payload). I re-sent this same payload a second time at a later point and got the same result (`302 FOUND`, fresh `user_id=1` cookie, new timestamp) — confirming the bypass is repeatable, not a one-off.

   `![SQLi payload sent to /login — 302 response issuing user_id=1 cookie](../evidence/08-novacart-auth-bypass/02-sqli-bypass-request.png)`

3. Followed the redirect to `GET /` using the new cookies. The response body's account-menu section rendered `<a href="/profile">admin</a>` — contrasted with the baseline in step 1, where the authenticated account was `alice`.

4. Sent `GET /profile`. The `session` cookie value used in this request (`...ax0W6A.fKaJfw2RNB2z5CouW6R9Bw`) is 5 characters shorter than the value the server issued in step 2 (`...ax0W6A.fKaJfw2RNB2z5CouW6R9BwtgkYs`), yet the server still returned an authenticated admin response. This suggests the session value is not being compared for exact character-level integrity on every request. This is flagged as a notable observation, not a separately confirmed vulnerability. Response body confirmed:
   ```
   <h2>1</h2>
   <p>admin · admin</p>
   ```
   This corresponds to `user_id=1`, username `admin`, role `admin`.

   `![/profile response confirming admin · admin identity](../evidence/08-novacart-auth-bypass/03-profile-admin-identity.png)`

5. Sent `GET /admin` with the full, correctly-valued session cookie from step 2. Received a `200 OK` response containing:
   ```
   <h1>Admin dashboard</h1>
   <p>Review users, orders, and reporting data for the demo store.</p>
   ```
   with links to `/admin/users`, `/admin/orders`, `/admin/second-order-report`, and `/logs`.

   `![/admin dashboard reached via bypassed session](../evidence/08-novacart-auth-bypass/04-admin-dashboard-access.png)`

6. Sent `GET /admin/second-order-report?user_id=1` and `GET /admin/second-order-report?user_id=3`. Each returned a `200 OK` response showing a report filtered by that user's stored `preferred_category` (`electronics` for user 1, `clothing` for user 3). The endpoint returns per-user data by `user_id` when queried from the admin session, confirmed for these two IDs. **Note:** the `user_id=1` response body was truncated in capture — only two full product rows and a partial third row are present in evidence. `user_id=2` was not tested.

   `![second-order-report for user_id=1 — electronics category](../evidence/08-novacart-auth-bypass/05-second-order-report-user1.png)`
   `![second-order-report for user_id=3 — clothing category](../evidence/08-novacart-auth-bypass/06-second-order-report-user3.png)`

7. Sent `GET /admin/users`. Received a `200 OK` response with a full user directory, exposing all three accounts in the system with role, display name, and preferred category:

   | Id | Username | Role | Display Name | Preferred Category |
   |----|----------|------|--------------|---------------------|
   | 1 | admin | admin | 1 | electronics |
   | 2 | alice | student | (empty) | (empty) |
   | 3 | bob | student | Bob Smith | clothing |

   `![/admin/users directory — all three accounts exposed](../evidence/08-novacart-auth-bypass/07-admin-users-directory.png)`

---

## Evidence

- Raw `302 FOUND` response from a legitimate login as `alice` (demo credentials from the app's own homepage), with a session cookie whose base64 payload decodes to `{"role":"student","user_id":2,"username":"alice"}` — the baseline for comparison.
- Raw `302 FOUND` response from `/login` showing new `Set-Cookie` values issued in response to the SQLi payload, resulting in `user_id=1` despite the submitted username being `alice`. This payload was sent twice at different times with the same result, confirming repeatability.
- Raw `200 OK` response from `/profile` showing `user_id=1` and literal text `admin · admin`, returned directly in server-rendered HTML.
- Raw `200 OK` response from `/admin` showing server-rendered admin dashboard content (`<h1>Admin dashboard</h1>`) and links to admin-only sub-pages.
- Raw `200 OK` response from `/admin/users` showing a directory of all three user accounts (id, username, role, display name, preferred category) — see table above.
- Raw `200 OK` responses from `/admin/second-order-report?user_id=1` and `?user_id=3` showing per-user filtered product data (`user_id=1` response incomplete/truncated in capture).
- A link present in the `/profile` response to `/admin/second-order-report?user_id=1`, showing the `user_id` parameter is attacker-visible on that endpoint.

**Screenshots:** linked inline at each step above. Image files are not yet present — drop them into `../evidence/08-novacart-auth-bypass/` using the filenames referenced (`01-baseline-login-alice.png` through `07-admin-users-directory.png`) for the links to resolve.

---

## Impact

**Demonstrated:**
- Authentication bypass: submitting a SQL injection payload instead of a valid password resulted in a session cookie associated with `user_id=1`.
- That session was confirmed, via raw server responses, to carry the `admin` role (`/profile`), to reach the full admin dashboard (`/admin`), and to view a directory of all user accounts (`/admin/users`) — all without supplying valid admin credentials.
- The `/admin/users` response exposed all three accounts in the system (`admin`, `alice`, `bob`) along with role, display name, and preferred category for each.
- The admin session could retrieve per-user preference-filtered data via `/admin/second-order-report?user_id=`, confirmed for `user_id=1` and `user_id=3`.

**Theoretical / not demonstrated:**
- Whether `/admin/second-order-report?user_id=` enforces any authorization check at all — i.e., whether a non-admin session could also query arbitrary `user_id` values. Not tested. If true, this would be a separate broken-access-control/IDOR finding, independent of the SQLi.
- The content of `/admin/orders` and `/logs` — only the dashboard's links to them were observed, not their content.
- Whether the admin session can modify data (edit a user's role, alter an order, etc.) — only read access was tested.

---

## Severity

CVSS v3.1 vector: **`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`**

- **AV:N** — scored for conventional web deployment of a login endpoint; all testing in this report was loopback-only.
- **AC:L** — the payload is a single, well-known SQLi string with no special preconditions.
- **PR:N** — no valid credentials were required; the bypass itself grants the session.
- **UI:N** — no victim/third-party interaction involved.
- **S:U** — no evidence of impact beyond this component.
- **C:L** — confirmed disclosure of all three accounts' metadata (username, role, display name, preferred category) via `/admin/users`. Scored Low, not High, because the exposed fields are account/profile metadata, not credentials or payment data.
- **I:N** — no write/modify action was attempted, so Integrity impact is scored None.
- **A:N** — no availability impact observed or tested.

---

## Remediation

- Use parameterized queries / prepared statements for the login query instead of building SQL from unsanitized input — this is the root cause of the `' OR '1'='1' --` bypass succeeding.
- Backend source was not available; remediation above is stated at the pattern level (parameterized queries / prepared statements), not as a code-level fix.
- Independently of the SQLi fix, review session issuance logic so a session is only ever bound to the identity verified by a correct credential check.
- If `/admin/second-order-report` is confirmed to lack per-request authorization checks, add server-side role/ownership verification independent of the login fix.

---

## Limitations / What I Did NOT Test

- No failed (wrong-password) login attempt was captured. The baseline used instead is a legitimate, successful login as `alice` — this shows normal, non-bypassed behavior, but is not the same as a rejected-credential comparison.
- Did not retrieve the content behind `/admin/orders` or `/logs`.
- Did not test whether the admin session can modify data (no write action attempted).
- Did not test `/admin/second-order-report?user_id=` from a non-admin session — if a non-admin session can also query arbitrary IDs there, that is a separate broken-access-control finding.
- Did not test `/reports`, `/upload`, `/api-test`, `/search`, or `/filter`.
- Browser-based reproduction of this session gave inconsistent results across attempts; the root cause was not isolated. Raw HTTP evidence was captured independently via Caido and is unaffected by this.
- Did not confirm whether the application is reachable beyond `127.0.0.1`.
