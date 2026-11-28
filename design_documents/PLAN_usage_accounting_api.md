# Plan: per-tenant usage accounting API

**Status:** revised after review, 2026-11-28. Nothing is implemented.
**Repo:** `admin_master_control` (the management console), branch `feat/usage-accounting-api` off `main`.
**Related:** `PROPOSAL_platform_observability.md` §2 and §7. This plan is the first, narrow piece of the metering that proposal describes.

---

## 1. Purpose and scope

An external billing system measures each tenant's usage for metered billing: a per-seat charge plus data overages, with the details still to be decided. It reads that usage through an API on the management console, authenticated by a bearer secret set for the cluster and restricted to an IP allowlist.

**The API only reports resource usage.** Prices, plans, margins and statements belong to the billing system.

| Measure | What is reported |
|---|---|
| **Active users** | The **peak daily active users** in a window, plus the number of distinct people active in it. |
| **Active storage** | The bytes of active data the tenant holds: now, at the peak, and on average over a window. |

Every window is a **parameter of the call** (`from`, `to`, `tz`).

### Decisions taken in review (2026-11-28)

| # | Decision |
|---|---|
| D1 | Active users are measured as the **daily peak**. There is no concurrent-session measure and no idle-time parameter. |
| D2 | Storage reports **active data only**: the current version of each live file. Version history, the bin and renditions are **not** reported. The billing system covers them with a margin. |
| D3 | The core's database tables are the source of truth, and are read directly through a read-only connection. The rows that are still active cover the windows billing is run for. |
| D4 | An **IP allowlist is required** as well as the bearer secret. |
| D5 | **Administration tasks do not count as activity.** Someone who only manages users and roles is not an active user. |

**Out of scope:** invoices and pricing; egress, conversion and AI usage; a console UI for usage. Any of these could come later on top of the same module.

---

## 2. What the code has today (findings)

1. **No existing per-tenant storage number is usable.**
   - `GetStorageUsage` (gRPC) returns the **node's** disk usage. It ignores the tenant, and returns fixed fake numbers when no tracker is present.
   - `Database::get_storage_usage` queries a column, `files.is_deleted`, that does not exist (the column is `deleted`). It can only fail, and nothing calls it.
   - The console therefore computes the figure itself.
2. **Where the bytes are.**
   - `tenant_<id>.versions.size` has one row per stored version, and `files.size` mirrors the current one.
   - **Active data** is the newest version of each file that is not deleted, has no deleted ancestor, is not a folder, and is not a rendition.
   - A rendition is a hidden child whose parent is a *file*, not a folder.
3. **`versions.size` is the logical size, not the stored size.**
   - Storage v2 compresses blocks where it is permitted to, and adds encryption overhead, so the bytes stored differ from the bytes uploaded.
   - Logical bytes are what a customer can check against what they uploaded, and they don't change if the platform's compression changes.
4. **Known stale sizes in production.**
   - 72 rows from copy operations carry the wrong size; `remediate_copy_sizes.sql` has not been run.
   - Sizes from the earliest seed data are also stale.
   - **Both must be corrected before the first billed period.** These are production writes and need a separate go-ahead.
5. **No record of when anyone last logged in.** Nothing stores a last-login time. The only record of activity is the per-tenant `audit_log` in the core's database:
   - indexed on `(actor, ts)`;
   - partitioned by day;
   - keeps two complete calendar months in Postgres before older rows are archived.
6. **Only the web API records logins.**
   - The http_bridge emits `login_success`, `token_refresh` and `mfa_success`. WebDAV, MCP and API-key access emit no login event.
   - The core does emit an event for every file operation, through any door.
   - So "active" has to mean *used the files*, not *logged in*, or WebDAV-only users would never count.
7. **`actor` is not a canonical identity.**
   - It is a uid on some emitters and an email address on others.
   - It includes platform workers: `svc-*` accounts in `ou=services`, and conversion and indexing workers.
   - It includes outside people using share links: `share:<link>|<email>`.
8. **Membership is LDAP group membership.** A user is a member if they belong to any group under `ou=<tenant>,ou=tenants,…`. Accounts in `ou=services` are members too, so they have to be excluded.
9. **The console already reads the core's database read-only** (`AMC_CORE_PG_*`, used for `public.tenants`). Both queries in this plan use that connection, so no new credential or network path is needed.

---

## 3. Access control

### 3.1 Configuration

| Variable | Meaning |
|---|---|
| `AMC_ACCOUNTING_TOKENS` | Comma-separated bearer secrets. Two values allow rotation: add the new one, move the billing system over, remove the old one. |
| `AMC_ACCOUNTING_ALLOWED_CIDRS` | **Required.** Comma-separated source networks allowed to call the API, such as the billing system's egress addresses (`203.0.113.10/32`). |
| `AMC_ACCOUNTING_TRUSTED_PROXIES` | The address of the nginx in front of the console. The client address is taken from `X-Forwarded-For` **only** when the connection comes from one of these. Otherwise the socket peer is used, so a client cannot spoof the header to get past the allowlist. |
| `AMC_ACCOUNTING_MAX_WINDOW_DAYS` | The longest window one call may ask for. Default 93. |
| `AMC_ACCOUNTING_SETTLE_MINUTES` | How long after `to` a window is reported as final (§4.4). Default 15. |
| `AMC_ACCOUNTING_SNAPSHOT_INTERVAL_S` | How often storage is measured. Default 3600. |

**The API is on only when both the tokens and the allowlist are set.**
- If either is empty, the routes are not mounted (they return 404), and `/readyz` says which setting is missing.
- There is no "allow any address" value. Opening the API to everyone would take a deliberate `0.0.0.0/0`, and `/readyz` reports it if set.

**Ansible:**
- New variables `amc_accounting_tokens` (vault), `amc_accounting_allowed_cidrs` and `amc_accounting_trusted_proxies`, all defaulting to empty, so a deploy alone does not open the API.
- They are added to the existing `no_log` environment block in `roles/admin_master_control/tasks/main.yml`.
- nginx on `management.<base>` already forwards to the console. It must **set** `X-Forwarded-For` to `$remote_addr`, not append to a client-supplied header. This needs checking in the vhost template.

### 3.2 Rules

- **Separate from administrator logins, in both directions.** The accounting secret is accepted only on `/v1/accounting/*`, and an administrator JWT is refused there. A leaked billing secret cannot reach the console, and an administrator session is not a billing credential.
- **Order of checks:** the allowlist first, then the token. A caller from outside the allowlist gets `403` without the token being looked at, so the API can't be used to test guesses from an arbitrary address.
- **Strength:** each secret must be at least 32 bytes, or `/readyz` is red and every call is refused. Generate one with `openssl rand -base64 48`.
- **Constant-time comparison:**
  - Compare SHA-256 digests with `hmac.compare_digest`, checking every configured value without stopping at the first match.
  - Never log the secret.
  - Each call logs a fingerprint instead: the first 8 hex characters of its SHA-256. That shows which of two rotating secrets is still in use.
- **No personal data in responses:** only tenant ids, counts and bytes. A disputed number is answered by an administrator from the ledger, not through this API.
- **Logging, metrics and rate limit:**
  - Each call increments `amc_accounting_requests_total{route,outcome}` and logs one line: fingerprint, client address, tenant, window, duration.
  - Calls are rate-limited per fingerprint, by default 60 per minute, because each one is an aggregate scan of the core's database.

---

## 4. API

Everything is under `/v1/accounting`.
- Times are RFC 3339 with an offset.
- Windows are **half-open, `[from, to)`**, so an event or measurement on a boundary belongs to exactly one period.
- Each response carries `method_version`, so a change in how a number is computed is visible, and `computed_at`.

### 4.1 Parameters

| Param | Required | Default | Notes |
|---|---|---|---|
| `from`, `to` | yes, except for the live storage call | | `from < to`, at most `MAX_WINDOW_DAYS` apart. |
| `tz` | no | `UTC` | IANA name. Decides where each **day** starts for the daily peak, so a customer's day is their calendar day. A DST day is 23 or 25 hours long, which is correct. |
| `series` | no | `false` | Also return the per-day active user counts and the daily storage peaks. |

### 4.2 Endpoints

| Method and path | Returns |
|---|---|
| `GET /v1/accounting/tenants` | Every tenant in `public.tenants` with `state` and `state_since`, including suspended and decommissioned ones, so the billing system sees a tenant stop rather than inferring it from missing data. |
| `GET /v1/accounting/tenants/{tenant}/users` | Active users in the window (§5.1). |
| `GET /v1/accounting/tenants/{tenant}/storage` | Active storage in the window: level at the end, peak, average (§5.2). Without `from`/`to` it measures **now**. |
| `GET /v1/accounting/tenants/{tenant}/usage` | Both of the above in one response. |
| `GET /v1/accounting/usage` | `usage` for every tenant: the batch call for a billing run. Same parameters. |

### 4.3 Example

`GET /v1/accounting/tenants/acme/usage?from=2026-11-01T00:00:00-05:00&to=2026-12-01T00:00:00-05:00&tz=America/New_York`

```json
{
  "tenant": "acme",
  "window": {"from": "2026-11-01T05:00:00Z", "to": "2026-12-01T05:00:00Z",
             "tz": "America/New_York"},
  "final": true,
  "method_version": "1",
  "computed_at": "2026-12-01T06:02:11Z",
  "users": {
    "peak_daily_active": {"value": 29, "day": "2026-11-18"},
    "distinct_active": 41,
    "members_at_end": 47
  },
  "storage": {
    "unit": "bytes (logical, active data)",
    "active_at_end": 97000000000,
    "peak": {"value": 98200000000, "at": "2026-11-27T14:00:00Z"},
    "average": 95100000000,
    "coverage": {"expected_measurements": 720, "present": 720}
  }
}
```

`members_at_end` is informational: the number of tenant members at `to`, or now if `to` is in the future, excluding `ou=services`. It is cheap to report, and shows seats that were assigned but not used.

### 4.4 Errors and "not yet final"

The rule is **never return an estimate presented as a measurement.**

| Case | Response |
|---|---|
| Caller's address is outside the allowlist | `403`. |
| Bad, short or missing token | `401`, with the same body in every case. |
| Unknown tenant | `404`. |
| `from >= to`, window too long, bad `tz` | `400` with a reason code. |
| `from` is earlier than the oldest event still in that tenant's ledger | `422 window_outside_retained_ledger`, giving the earliest `from` that can be served. A smaller count is never returned instead. This is a safety net; per D3, billing windows fall inside the retained rows. |
| `to` is later than now minus the settle time | `200` with `"final": false`. Events still being delivered can change the answer, so the billing system should close a period only on `final: true`. |
| Storage measurements missing in the window, for example the console was down | `200` with `coverage.present < expected`. Peak and average are computed from the measurements that exist; nothing is filled in. |
| Core database unreachable | `503`. |

---

## 5. How the numbers are computed

The logic is in a new `accounting.py` of pure functions over query results, tested without a database. A thin `accounting_api.py` holds the router.

### 5.1 Active users: peak daily active

**Who counts.** A person is active on a day if, on that day in `tz` and within `[from, to)`, they are the actor of at least one event meeting all of these:

1. **Outcome `ok`.** Failed logins and denied requests do not make anyone active.
2. **It is a use of the product, not administration (D5).** The allowlist, kept as one reviewed table in code and versioned by `method_version`:

   | Category | Counted | Why |
   |---|---|---|
   | `access` | yes | reading, downloading, previewing, listing |
   | `mutate` | yes | uploading, editing, moving, deleting, restoring |
   | `permission` | yes | sharing a file or folder with someone, which ordinary users do on their own files |
   | `auth` | only `login_success`, `mfa_success`, `token_refresh` | signing in to use the product |
   | `user` | **no** | creating, inviting and removing accounts |
   | `admin` | **no** | tenant administration: roles, settings, policies |

   An administrator who also works with files is counted, for the file work. An account that only administers is not.
3. **Not a platform identity.** `svc-*` accounts, anything in `ou=services`, and worker identities are excluded.
4. **Not an outside share-link user.** `share:*` actors are excluded.
   - Delegation trap: the core records a share-link download as if the link's **creator** did it, so the creator could appear active on a day they did nothing.
   - Core events that belong to a share-link request are skipped; the share door's own event is the one recorded for it.
   - How to recognise those core events is checked against real events during implementation (§8, step 2).

**One person, one count.**
- Each distinct raw `actor` is resolved once per call through LDAP, matching `uid` **or** `mail`, to a canonical uid.
- An actor that resolves to nobody, such as a deleted account, still counts, keyed by its raw string. The person was active; they just can't be merged with anyone.
- Membership does not gate activity: someone removed during the period counts for the days they were active.

**Query.** It returns distinct `(day, actor)` pairs, at most users × days rows, so it stays small. It uses the `(actor, ts)` index and only the window's daily partitions.
```sql
SELECT (date_trunc('day', ts AT TIME ZONE :tz))::date AS day, actor
  FROM "tenant_<id>".audit_log
 WHERE ts >= :from AND ts < :to
   AND outcome = :ok
   AND <category/action allowlist>
 GROUP BY 1, 2;
```

**Calculation, in Python:**
1. Canonicalise the actors and drop the excluded ones.
2. Count the distinct people per day.
3. `peak_daily_active` = the highest daily count. On a tie, report the **earliest** day so the result is deterministic.
4. `distinct_active` = the distinct people across the whole window.
5. A day only partly inside `[from, to)` is counted over the part inside. For a calendar-month window in the same `tz`, every day is whole.

Invariant, tested: `peak_daily_active ≤ distinct_active ≤` the people with any event at all.

**Cost.** The batch call goes through tenants one at a time, so the core database sees one scan at a time. On current volumes a one-month window should take well under a second per tenant; this is measured before relying on it (§7).

### 5.2 Active storage

The core has no history of storage levels, so a window query needs measurements taken over time. The console measures **every hour** and keeps the results in its own database.

**Measurement query** (per tenant, read-only, on `AMC_CORE_PG_*`): the size of the newest version of every active file.
```sql
WITH RECURSIVE dead AS (            -- deleted folders and everything beneath them
  SELECT uid FROM "tenant_<id>".files WHERE deleted
  UNION
  SELECT f.uid FROM "tenant_<id>".files f JOIN dead d ON f.parent_uid = d.uid)
SELECT COALESCE(SUM(v.size), 0)
  FROM "tenant_<id>".files f
  JOIN "tenant_<id>".files p ON p.uid = f.parent_uid AND p.is_container   -- not a rendition
  JOIN LATERAL (SELECT size FROM "tenant_<id>".versions
                 WHERE file_uid = f.uid
                 ORDER BY version_timestamp DESC LIMIT 1) v ON true
 WHERE NOT f.is_container AND NOT f.deleted AND NOT f.erased
   AND f.uid NOT IN (SELECT uid FROM dead);
```
- Top-level files have the tenant root as their parent. The root is a folder, but the join above has to be checked against how the root is stored.
- "Newest version" must follow the core's own ordering for version ids, including the `<ts>-N` suffix. That ordering is covered by `test_version_selection`; the SQL must match it, or it must be confirmed that ordering by text is equivalent.

**Measurement table**, in the console's own database:
```sql
CREATE TABLE IF NOT EXISTS usage_storage_snapshot (
  tenant_id      TEXT        NOT NULL,
  taken_at       TIMESTAMPTZ NOT NULL,
  active_bytes   BIGINT      NOT NULL,
  method_version TEXT        NOT NULL,
  PRIMARY KEY (tenant_id, taken_at));
```
- Rows are inserted only, never updated, so the same past window gives the same answer.
- Rows are kept for 25 months (configurable). There is one row per tenant per hour.

**Scheduler:**
- A thread in the console process.
- It runs on the hour, under a Postgres advisory lock so two console replicas don't both measure.
- A failure is recorded as a missing row and counted in `amc_storage_snapshot_failures_total`. It never writes a guessed row.

**Over a window:**
- `active_at_end` = the last measurement before `to`.
- `peak` = the largest measurement in the window.
- `average` = a time-weighted average. Each measurement holds until the next one, the level entering the window is the last measurement at or before `from`, and everything is clipped to `[from, to)`.
- The billing system chooses which of these to bill overages on.

**Live call** (no window): runs the query on the spot and returns `"live": true`. It writes no row.

**Limitation:** a file uploaded and deleted between two measurements is not seen. With hourly measurements that is at most an hour of the bytes involved, which is immaterial for data overages billed per month.

---

## 6. Files to change

| File | Change |
|---|---|
| `src/admin_master_control/config.py` | The `AMC_ACCOUNTING_*` fields, plus parsing and validation for the token list and CIDR list. |
| `src/admin_master_control/accounting.py` (new) | The activity allowlist, actor canonicalisation, the daily peak, the storage window arithmetic. Pure functions. |
| `src/admin_master_control/accounting_store.py` (new) | The read-only SQL against the core, the measurement table, the advisory-locked scheduler. |
| `src/admin_master_control/accounting_api.py` (new) | The router: allowlist and trusted-proxy check, bearer check, rate limit, parameter validation, error mapping. |
| `src/admin_master_control/auth.py` | Refuse the accounting secret on the existing administrator routes. |
| `src/admin_master_control/app.py` | Mount the router only when tokens and allowlist are both set; start the scheduler; readiness checks (disabled, short secret, open allowlist, age of the last measurement). |
| `src/tests/test_accounting_*.py` (new) | See §7. |
| `README.md` | An accounting section: configuration, rotation, the allowlist, `final`, and the direct-database read (D3). |
| `scripts/Ansible/roles/admin_master_control/…` + group_vars | The three new variables. Check that the nginx `management` vhost sets `X-Forwarded-For` rather than appending to it. |

There is **no change to the core** or any other service. The shared `metrics.py` stays verbatim; the new counters are registered from `accounting_api.py`.

---

## 7. Tests

**Unit tests**, no database needed:
- **Daily peak:**
  - a tie reports the earliest day;
  - a part-day at the window's edge;
  - DST days of 23 and 25 hours in `tz`;
  - one person under uid and email counted once;
  - an unresolved actor is still counted.
- **Exclusions:**
  - `svc-*` and `share:*` actors;
  - denied and failed events;
  - `user`/`admin` category events, so an admin-only account is not active;
  - core events that belong to share-link requests.
- **Storage:**
  - files under a deleted folder, renditions, older versions and erased files are excluded;
  - the newest version is chosen correctly when two share a timestamp (`<ts>-N`);
  - the time-weighted average, the level carried in from before `from`, gaps in the measurements, and measurements on the boundary.
- **Access:**
  - from outside the allowlist, `403` without the token being checked;
  - a spoofed `X-Forwarded-For` from an untrusted peer is ignored;
  - a wrong, short or missing token gives an identical `401`;
  - both secrets work during a rotation;
  - an admin JWT is refused here, and the accounting secret is refused on admin routes;
  - with tokens or allowlist unset, `404`.
- **Errors:** `422` before retention; `final:false` inside the settle time; the `400` cases.

**Live test** against the dev stack (`FE_PASS=… tests/test_e2e_accounting.sh`):
1. User A works through the web API.
2. User B works **only** over WebDAV with a service credential.
3. User C, a tenant admin, only changes a role.
4. Check that A and B count on that day and C does not, and that the `svc-*` worker activity triggered by the uploads does not count.
5. Upload, add a version, delete, then restore, and check `active` follows only the current, live data.
6. Time a one-month window on the dev ledger.

**Before the first billed period:** correct the stale sizes in production (§2.4). This needs a separate go-ahead.

---

## 8. Order of work

1. Config, the allowlist, the token check and an empty router, with the access tests. This is the security boundary, so it lands first.
2. Active users. Check the allowlist and the share-link rule against **real** events from the dev ledger, then build the daily peak and its tests.
3. Active storage: the measurement query, the table and scheduler, the window arithmetic, the live call.
4. The batch endpoint, readiness, metrics, README.
5. Ansible variables and the nginx header check. Deploy to dev and run the live test.
6. Review, then merge to `main` and deploy when you ask. Production stays disabled until the secret and allowlist are set in the vault.

---

## 9. Still open

- **The `permission` category.** A user sharing their own file counts as active; a tenant admin changing ACLs on a folder they don't otherwise use would also count. I don't think this is worth more machinery. Say if you'd rather exclude `permission` entirely.
- **The billing system's egress addresses** for `AMC_ACCOUNTING_ALLOWED_CIDRS`, once the system is chosen.
