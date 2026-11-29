# Plan: per-tenant usage accounting API

**Status:** revised after review, 2026-11-28 (tenth revision: usage dashboard in the console). Nothing is implemented.
**Repo:** `admin_master_control` (the management console), branch `feat/usage-accounting-api` off `main`.
**Related:** `PROPOSAL_platform_observability.md` §2 and §7. This plan is the first, narrow piece of the metering that proposal describes.

---

## 1. Purpose and scope

An external billing system measures each tenant's usage for metered billing: a per-seat charge plus data overages, with the details still to be decided. It reads that usage through an API on the management console, authenticated by a bearer secret set for the cluster and restricted to an IP allowlist.

**The API only reports resource usage.** Prices, plans, margins and statements belong to the billing system.

| Measure | What is reported |
|---|---|
| **Active users** | The **peak daily active users** in a window, plus the number of distinct people active in it. |
| **Storage** | Bytes, files and versions in three classes, **active**, **deleted** and **renditions**, each now, at the peak, and on average over a window. |
| **AI usage** | Model calls and tokens (input, output, cached input) per provider, model and feature, so AI service costs can be passed on. |

Every window is a **parameter of the call** (`from`, `to`, `tz`).

### Decisions taken in review (2026-11-28)

| # | Decision |
|---|---|
| D1 | Active users are measured as the **daily peak**. There is no concurrent-session measure and no idle-time parameter. |
| D2 | Storage is reported in **three classes**: **active** (every retained version of each live file, earlier versions included), **deleted** (files in the bin, including everything under a deleted folder) and **renditions**. All three are reported because they are important metrics whatever the billing model. Billing is expected to use active storage and cover the other two with a margin, but that is the billing system's choice. (Revised twice on 2026-11-28: back versions were first left out, then deleted and renditions were added to the report.) |
| D3 | The core's database tables are the source of truth, and are read directly through a read-only connection. The rows that are still active cover the windows billing is run for. |
| D4 | An **IP allowlist** restricts which remote addresses may call the API, on top of the bearer secret. It is **optional** (revised with D13): it is needed only for a caller on another machine, and without it the API answers local callers alone. |
| D5 | **Administration tasks do not count as activity.** Someone who only manages users and roles is not an active user. |
| D6 | **AI usage is reported as token counts**, so AI service costs can be passed on. The API reports tokens, not money; the billing system applies each provider's per-model rates. (Added 2026-11-28.) |
| D7 | **Platform re-indexes are excluded from tenant AI usage.** AI spending the platform causes for its own reasons, such as re-indexing after an embedding model change or the reconcile sweep, is never reported against a tenant. |
| D8 | **One billing solution, one release.** The csai and discussion recording, the console API and the Ansible changes are built and released together, not staged. AI usage is internal reporting, so there is no rush to start counting ahead of the rest. |
| D9 | **Sharing is not activity.** Creating, changing or revoking a share (an ACL grant or a share link) does not make anyone active, and neither does someone else using a share. A removed user's open share links therefore never keep them counted as active. |
| D10 | **The IP allowlist takes several entries**, each a single address or a range, IPv4 or IPv6. |
| D11 | **AI tokens are tracked per model**, because each model is priced differently. Every call records the exact model it used, and every report is broken down by model first. |
| D12 | **Cancelled calls are their own metric.** A model call stopped before it finished (a chat the user stops or leaves, a cancelled research or extraction run) is reported apart from completed calls, per model and per feature. It is tracked even if it is not billed: the provider may still charge for it, and a high cancellation rate says something about the product. |
| D13 | **Localhost is always an allowed source.** A billing integration (Stripe or similar) will often run on the same host as the platform, and needs no allowlist entry to call the API. The bearer secret is still required. See §3.3 for how *local* is decided. |
| D14 | **The console has a usage dashboard** for deployment administrators. It shows exactly what the accounting API reports, and works whether or not the API is switched on. Viewing it needs `system_observer`, the role that already reads across tenants. (Added 2026-11-28.) |

**Also in scope:** a **usage dashboard** in the console (§6), so administrators see the same numbers the billing system receives.

**Out of scope:** invoices and pricing (including AI prices); egress and conversion time. Either could come later on top of the same module.

---

## 2. What the code has today (findings)

1. **No existing per-tenant storage number is usable.**
   - `GetStorageUsage` (gRPC) returns the **node's** disk usage. It ignores the tenant, and returns fixed fake numbers when no tracker is present.
   - `Database::get_storage_usage` queries a column, `files.is_deleted`, that does not exist (the column is `deleted`). It can only fail, and nothing calls it.
   - The console therefore computes the figure itself.
2. **Where the bytes are.**
   - `tenant_<id>.versions.size` has one row per stored version, and `files.size` mirrors the current one.
   - A rendition is a hidden child whose parent is a *file*, not a folder.
   - Every version row of every non-folder file falls into exactly one class, so the three add up to the tenant's total:

     | Class | Rule |
     |---|---|
     | **renditions** | The file is a rendition. This applies whether its source file is live or deleted, so the class is all derived data. The part that is in the bin (its source was deleted, or the rendition itself was soft-deleted) is also shown separately as `renditions.of_deleted`. Whether the conversion pipeline soft-deletes a rendition it replaces has to be checked: if it does, those would make `of_deleted` read high, and they would be better reported apart. |
     | **deleted** | Not a rendition, and the file or one of its ancestors is soft-deleted. It is restorable with Undelete. |
     | **active** | Everything else: every version of each live file, earlier versions included. |

   - Erased files contribute nothing, because erasure destroys their version rows.
   - A version cull (`CULL_VERSIONS`) deletes version rows, so culling history lowers whichever class the file is in. The object-store copies a cull leaves behind are a platform cost and are not reported.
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
9. **The console already reads the core's database read-only** (`AMC_CORE_PG_*`, used for `public.tenants`). The user and storage queries use that connection, so they need no new credential or network path.
10. **AI token counts are read, then mostly discarded.**
    - Every csai chat provider already reads token usage from the model's response: Anthropic's `input_tokens`/`output_tokens`, and the OpenAI-compatible `prompt_tokens`/`completion_tokens` (streams ask for a closing usage chunk). Each passes it to `report_usage()` (`providers/base.py`).
    - `report_usage()` goes nowhere unless a caller has wrapped the call in `collect_usage(sink)`. Only the **headless** routes do (`/v1/extract`, research). Their sink adds input and output together into a **Redis** counter per API key per day with a **2-day TTL**, for the daily token limit. That is a rate limit, not a record. It has no tenant, model or input/output split, and it expires.
    - The in-app **chat** (`/chat` WebSocket), the prompt-set builder, and every **embedding** call (indexing documents, embedding search queries) record nothing. The embedding providers don't read the usage the API returns at all.
    - Production uses **DeepInfra**, a paid per-token service, for both csai chat (`deepseek-ai/DeepSeek-V4-Flash`) and csai embeddings (`BAAI/bge-base-en-v1.5`). Indexing embeddings are therefore a real cost that grows with every upload, not only with chat.
    - The discussion service embeds comments with a **self-hosted Ollama** model (`nomic-embed-text`). That costs compute but nothing per token. Its AI summary is off by default.
    - folder_actions' extraction plug-in calls csai's `/v1/extract/jobs`, so its tokens are spent, and caught, inside csai.
    - MCP clients bring their own model. Their tokens are spent outside the platform and are not ours to count.

---

## 3. Access control

### 3.1 Configuration

| Variable | Meaning |
|---|---|
| `AMC_ACCOUNTING_TOKENS` | Comma-separated bearer secrets. Two values allow rotation: add the new one, move the billing system over, remove the old one. |
| `AMC_ACCOUNTING_ALLOWED_CIDRS` | **Optional.** Empty means local callers only (§3.3); `/readyz` reports that as a fact, not as a fault. Any number of comma-separated entries (D10), each a single address (`203.0.113.10`, read as `/32`, or `/128` for IPv6) or a range (`198.51.100.0/24`, `2001:db8::/48`). For example, the billing system's egress addresses plus an operator's network. An invalid entry makes `/readyz` red and the API refuses every remote call, rather than silently dropping that entry. |
| `AMC_ACCOUNTING_TRUSTED_PROXIES` | The address of the nginx in front of the console. The client address is taken from `X-Forwarded-For` **only** when the connection comes from one of these. Otherwise the socket peer is used, so a client cannot spoof the header to get past the allowlist. |
| `AMC_ACCOUNTING_MAX_WINDOW_DAYS` | The longest window one call may ask for. Default 93. |
| `AMC_ACCOUNTING_SETTLE_MINUTES` | How long after `to` a window is reported as final (§4.4). Default 15. |
| `AMC_ACCOUNTING_SNAPSHOT_INTERVAL_S` | How often storage is measured. Default 3600. |

**The tokens switch the API on; the allowlist only governs remote callers (D13).**
- With no tokens, nothing is mounted anywhere (404), and `/readyz` says so.
- With tokens and an empty allowlist, the API answers **local callers only** (§3.3). Remote calls through nginx get `404`, as if the API did not exist.
- With tokens and an allowlist, local callers and the listed remote addresses are both admitted.
- There is no "allow any address" value. Opening the API to everyone would take a deliberate `0.0.0.0/0`, and `/readyz` reports it if set.

**Ansible:**
- New variables `amc_accounting_tokens` (vault), `amc_accounting_allowed_cidrs` and `amc_accounting_trusted_proxies`, all defaulting to empty, so a deploy alone does not open the API, not even locally.
- `amc_accounting_local_publish`, default `127.0.0.1:8106:8106`: the local listener (§3.3), published on the host's loopback only, beside the existing `127.0.0.1:8105:8103`.
- They are added to the existing `no_log` environment block in `roles/admin_master_control/tasks/main.yml`.
- nginx on `management.<base>` already forwards to the console. It must **set** `X-Forwarded-For` to `$remote_addr`, not append to a client-supplied header. This needs checking in the vhost template.

### 3.2 Rules

- **Separate from administrator logins, in both directions.** The accounting secret is accepted only on `/v1/accounting/*`, and an administrator JWT is refused there. A leaked billing secret cannot reach the console, and an administrator session is not a billing credential.
- **Order of checks:** where the call came from first (local listener, or an allowlisted remote address), then the token. A caller from outside the allowlist gets `403` without the token being looked at, so the API can't be used to test guesses from an arbitrary address.
- **Strength:** each secret must be at least 32 bytes, or `/readyz` is red and every call is refused. Generate one with `openssl rand -base64 48`.
- **Constant-time comparison:**
  - Compare SHA-256 digests with `hmac.compare_digest`, checking every configured value without stopping at the first match.
  - Never log the secret.
  - Each call logs a fingerprint instead: the first 8 hex characters of its SHA-256. That shows which of two rotating secrets is still in use.
- **No personal data in responses:** only tenant ids, counts and bytes. A disputed number is answered by an administrator from the ledger, not through this API.
- **Logging, metrics and rate limit:**
  - Each call increments `amc_accounting_requests_total{route,outcome}` and logs one line: fingerprint, client address, tenant, window, duration.
  - Calls are rate-limited per fingerprint, by default 60 per minute, because each one is an aggregate scan of the core's database.

### 3.3 What counts as localhost

"Allow localhost" cannot be decided by looking at the connection's source address. The console runs in a container whose port is published on the host's loopback (`127.0.0.1:8105`), and the host's nginx proxies `management.<base>` to that same port. So **every request from the internet also arrives from a local address.** A rule that trusted local source addresses would let anyone on the internet past the allowlist.

So *local* is decided by **which listener the call arrives on**, not by its address:

| Listener | Reached by | Source check |
|---|---|---|
| **Public**, the existing `:8103`, published `127.0.0.1:8105` | nginx, i.e. the internet | The client address from `X-Forwarded-For`, set by nginx and trusted only from `AMC_ACCOUNTING_TRUSTED_PROXIES`, must be in the allowlist. A request from the proxy **without** `X-Forwarded-For` is refused, so a misconfigured nginx fails closed instead of making the internet look local. |
| **Local** (new), `:8106` in the container, published `127.0.0.1:8106` | Processes on the host, and containers on the platform's own podman network | Always admitted (D13). Serves **only** `/v1/accounting/*`: no administrator routes, no SPA. **nginx never proxies to it**, and a check in the Ansible role fails the deploy if any vhost template names that port. |

- The bearer secret is required on both listeners. Localhost is trusted to *reach* the API, not to skip authentication.
- **Containers on the platform network can reach the local listener too**, as `fileengine-admin-master-control:8106`. That is deliberate, because a billing integration may well run as a container beside the platform. It matches the platform's existing trust boundary: the core's gRPC port is open to that network in the same way.
- A **host-local integration** calls `http://127.0.0.1:8106/v1/accounting/...`. One in a container on the platform network uses the container name. Neither needs an allowlist entry.
- The single-host `docker_unified` stack gets the same second port. Its compose file publishes it on loopback only, and its nginx does not proxy it.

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
| `GET /v1/accounting/tenants/{tenant}/storage` | Storage in the window, per class: level at the end, peak, average, plus file and version counts at the end (§5.2). Without `from`/`to` it measures **now**. |
| `GET /v1/accounting/tenants/{tenant}/ai` | AI usage in the window: calls and tokens per provider, model and feature (§5.3). Optional `series=true` adds one row per day. |
| `GET /v1/accounting/tenants/{tenant}/usage` | Users, storage and AI usage in one response. |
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
    "unit": "bytes (logical)",
    "active": {
      "at_end": 97000000000,
      "peak": {"value": 98200000000, "at": "2026-11-27T14:00:00Z"},
      "average": 95100000000,
      "files_at_end": 18342, "versions_at_end": 40117
    },
    "deleted": {
      "at_end": 4800000000,
      "peak": {"value": 6100000000, "at": "2026-11-09T10:00:00Z"},
      "average": 5200000000,
      "files_at_end": 911, "versions_at_end": 1404
    },
    "renditions": {
      "at_end": 6049018880,
      "peak": {"value": 6049018880, "at": "2026-11-30T23:00:00Z"},
      "average": 5700000000,
      "files_at_end": 15220, "versions_at_end": 15988,
      "of_deleted": {"at_end": 310000000}
    },
    "total": {
      "at_end": 107849018880,
      "peak": {"value": 108900000000, "at": "2026-11-27T14:00:00Z"},
      "average": 106000000000
    },
    "coverage": {"expected_measurements": 720, "present": 720}
  },
  "ai": {
    "by_model": [
      {"provider": "deepinfra", "model": "deepseek-ai/DeepSeek-V4-Flash", "hosting": "external",
       "calls": 1840, "input_tokens": 21400000, "cached_input_tokens": 3100000,
       "output_tokens": 1930000, "unmetered_calls": 0,
       "cancelled": {"calls": 46, "input_tokens": 520000, "cached_input_tokens": 0,
                     "output_tokens": 31000, "unmetered_calls": 2,
                     "unmetered_input_chars": 8200, "unmetered_output_chars": 1900},
       "by_feature": {"chat": {"calls": 1210, "input_tokens": 15800000, "output_tokens": 1450000,
                               "cancelled_calls": 44},
                      "extract": {"calls": 610, "input_tokens": 5500000, "output_tokens": 470000,
                                  "cancelled_calls": 2},
                      "prompt_builder": {"calls": 20, "input_tokens": 100000, "output_tokens": 10000}}},
      {"provider": "deepinfra", "model": "BAAI/bge-base-en-v1.5", "hosting": "external",
       "calls": 9620, "input_tokens": 48700000, "output_tokens": 0, "unmetered_calls": 0,
       "by_feature": {"index": {"calls": 9110, "input_tokens": 48200000},
                      "query": {"calls": 510, "input_tokens": 500000}}},
      {"provider": "ollama", "model": "nomic-embed-text", "hosting": "self",
       "calls": 3300, "input_tokens": 410000, "output_tokens": 0, "unmetered_calls": 0,
       "by_feature": {"comment_index": {"calls": 3300, "input_tokens": 410000}}}
    ],
    "coverage": {"recorders": ["csai", "discussion"], "first_record": "2026-12-03T00:00:00Z"}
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
   | `permission` | **no** | sharing a file or folder with someone, or changing who can see it (D9) |
   | `auth` | only `login_success`, `mfa_success`, `token_refresh` | signing in to use the product |
   | `user` | **no** | creating, inviting and removing accounts |
   | `admin` | **no** | tenant administration: roles, settings, policies |

   An administrator who also works with files is counted, for the file work. An account that only administers is not.
3. **Not a platform identity.** `svc-*` accounts, anything in `ou=services`, and worker identities are excluded.
4. **Not sharing, in either direction (D9).**
   - `share:*` actors, the outside people using a share link, are excluded.
   - Every event emitted by the share service itself is excluded: creating, changing, revoking or redeeming a link, and its video-viewing events. They are recognised by their emitting service or interface (`source_iface`), which is checked against real events during implementation.
   - Delegation trap: the core records a share-link download as if the link's **creator** did it. Without a rule for it, a link someone else is using would keep its creator counted as active, even after the creator has been removed from the tenant, for as long as the link stays open.
   - So core events that belong to a share-link request are skipped as well. A creator is active only on days they did something themselves.
   - How to recognise those core events is checked against real events during implementation (§9, step 2).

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

**Cost.** The batch call goes through tenants one at a time, so the core database sees one scan at a time. On current volumes a one-month window should take well under a second per tenant; this is measured before relying on it (§8).

### 5.2 Storage: active, deleted, renditions

The core has no history of storage levels, so a window query needs measurements taken over time. The console measures **every hour** and keeps the results in its own database.

**Measurement query** (per tenant, read-only, on `AMC_CORE_PG_*`): one pass over every version row, classified as in §2.2.
```sql
WITH RECURSIVE dead AS (            -- soft-deleted nodes and everything beneath them
  SELECT uid FROM "tenant_<id>".files WHERE deleted
  UNION
  SELECT f.uid FROM "tenant_<id>".files f JOIN dead d ON f.parent_uid = d.uid)
, classified AS (
  SELECT f.uid, v.size,
         NOT p.is_container           AS is_rendition,   -- parent is a file
         (f.uid IN (SELECT uid FROM dead)) AS in_bin
    FROM "tenant_<id>".files f
    JOIN "tenant_<id>".files p    ON p.uid = f.parent_uid
    JOIN "tenant_<id>".versions v ON v.file_uid = f.uid
   WHERE NOT f.is_container AND NOT f.erased)
SELECT CASE WHEN is_rendition THEN 'renditions'
            WHEN in_bin       THEN 'deleted'
            ELSE                   'active' END AS class,
       is_rendition AND in_bin                  AS rendition_of_deleted,
       COALESCE(SUM(size), 0)                   AS bytes,
       COUNT(DISTINCT uid)                      AS files,
       COUNT(*)                                 AS versions
  FROM classified
 GROUP BY 1, 2;
```
- A rendition of a deleted file is in `dead` because its parent is, so `rendition_of_deleted` falls out of the same recursion.
- Top-level files have the tenant root as their parent. How the root is stored has to be checked: if it has no `files` row, the join to `p` must become a `LEFT JOIN` that treats a missing parent as a folder, or every top-level file goes uncounted.
- Every version is summed, so no "newest version" ordering is needed and the `<ts>-N` version ids raise no ordering question.
- Two versions sharing one stored blob (copy, restore) are each counted at their logical size. That is what the customer sees as two versions.

**Measurement table**, in the console's own database:
```sql
CREATE TABLE IF NOT EXISTS usage_storage_snapshot (
  tenant_id      TEXT        NOT NULL,
  taken_at       TIMESTAMPTZ NOT NULL,
  active_bytes        BIGINT NOT NULL, active_files     BIGINT NOT NULL, active_versions     BIGINT NOT NULL,
  deleted_bytes       BIGINT NOT NULL, deleted_files    BIGINT NOT NULL, deleted_versions    BIGINT NOT NULL,
  rendition_bytes     BIGINT NOT NULL, rendition_files  BIGINT NOT NULL, rendition_versions  BIGINT NOT NULL,
  rendition_of_deleted_bytes BIGINT NOT NULL,
  method_version TEXT        NOT NULL,
  PRIMARY KEY (tenant_id, taken_at));
```
- Rows are inserted only, never updated, so the same past window gives the same answer.
- Rows are kept for 25 months (configurable). There is one row per tenant per hour.

**Scheduler:**
- A thread in the console process. It runs whether or not the accounting API is switched on, because the dashboard (§6) uses the same measurements.
- It runs on the hour, under a Postgres advisory lock so two console replicas don't both measure.
- A failure is recorded as a missing row and counted in `amc_storage_snapshot_failures_total`. It never writes a guessed row.

**Over a window:**
Computed the same way for each class and for the total:
- `at_end` = the last measurement before `to`. File and version counts are reported at the end only.
- `peak` = the largest measurement in the window. The classes peak at different hours, so the total's peak is generally **less** than the sum of the three class peaks. The averages and the end values do add up.
- `average` = a time-weighted average. Each measurement holds until the next one, the level entering the window is the last measurement at or before `from`, and everything is clipped to `[from, to)`.
- The billing system chooses which class and which of these figures to bill on.

**Live call** (no window): runs the query on the spot and returns `"live": true`. It writes no row.

**Limitation:** a change that happens and is undone between two measurements is not seen, such as an upload deleted within the hour. With hourly measurements that is at most an hour of the bytes involved, which is immaterial for data overages billed per month.

### 5.3 AI usage: token counts

Unlike storage, AI usage is a flow: each model call has a known cost at a known instant. So it is recorded **once per call, at the point of the call**, durably, and the API sums the records over the window. Nothing is sampled or estimated after the fact.

#### Where it is captured: the provider layer

Every model call in csai already goes through one of a few provider classes (`providers/chat.py`, `providers/embeddings.py`), and the chat ones already call `report_usage()`. That makes the provider layer the single place to capture usage:

1. **`report_usage()` always records.** Today it only reaches a sink when a caller set one. After this change it always writes a usage record, and the headless rate-limit sink keeps working as a second listener.
2. **The record carries the split and the model:** `provider`, `model`, `input_tokens`, `output_tokens`, and `cached_input_tokens` where the provider reports it (Anthropic `cache_read_input_tokens`; OpenAI-compatible `prompt_tokens_details.cached_tokens`). Input, output and cached input are priced differently by every provider, so adding them together, as the headless counter does now, loses exactly what billing needs.
3. **Embedding providers report too.** The OpenAI-compatible embeddings response (DeepInfra) carries `usage.prompt_tokens`, and Voyage returns `total_tokens`; both are currently ignored. They count as input tokens with zero output. The local `hash` embedder is not a model and records nothing.
4. **Attribution comes from context, not parameters.** In the same style as `collect_usage`, the caller sets a context variable with `tenant`, `feature`, `origin` and `request_id`. The few entry points set it once: the chat WebSocket, the headless routes, the extraction job runner, the prompt builder, the indexer, the search route. Then no call between them needs to change.
   - `feature` is one of `chat`, `research`, `extract`, `prompt_builder`, `index`, `query`, `comment_index`, from a fixed list kept in code.
   - `origin` is `tenant` (a person or a tenant's API key or folder action caused it) or `platform` (the platform did it for its own reasons: a re-index after an embedding model change, the reconcile sweep re-indexing files it found missing). Per D7, `platform` rows never appear in a tenant's figures. They are still recorded, so the all-tenants total can be checked against the provider's invoice (below).
   - The person or key is **not** stored in the usage record: tenant, feature and request id are enough for billing, and the request id leads to the audit event if a number is disputed.
5. **A call with no attribution is still recorded**, under tenant `""` and feature `unattributed`, and counted in a metric. A missing context is a bug to fix, and dropping its tokens would hide the bug and lose real spending.
6. **A cancelled call is recorded with `outcome = cancelled` (D12).** Cancelled means the call was stopped before the model finished: the user stops a chat answer or closes the page, a client disconnects from the chat WebSocket or a research stream, or a headless run is cancelled. Two things are recorded for it:
   - **The tokens, if the provider reported them.** DeepInfra and other OpenAI-compatible providers send usage in a final chunk, which a cancelled stream may never reach. The early-close path in `providers/chat.py` (`_closing`) tries to read it before closing.
   - **Otherwise the characters sent and received**, as an unmetered call (item 7).

   Cancelled calls are **never** added into the completed totals. The API reports them in a separate `cancelled` block per model, and as `cancelled_calls` per feature, so whether to bill them is the billing system's decision and the metric is visible either way.
7. **A call that reports no usage is recorded as `unmetered`.** This happens most often to a cancelled stream, and also with a provider that does not report usage. The record keeps the input and output **character** counts. The API returns these as `unmetered_calls`, **never converted to an estimated token count**, following §4.4's rule against presenting an estimate as a measurement. The billing system can decide how to treat them.
   - How often a cancelled DeepInfra stream still reports usage is measured during implementation.
8. **Failed calls count.** If the provider returned usage, it charged for it, so the record is written whatever happened to the request afterwards, with an `outcome` field.
9. **Cache hits are not calls.** A headless extraction answered from csai's cache costs nothing, so it writes no usage record. The existing cache-hit counter stays as it is.

#### The record

csai writes to a new table in **its own database**, in the global schema, not per tenant, because the console reads across tenants and a per-tenant table would make every window query a union of schemas:

```sql
CREATE TABLE IF NOT EXISTS public.llm_usage (
  id                  BIGSERIAL PRIMARY KEY,
  ts                  TIMESTAMPTZ NOT NULL DEFAULT now(),
  service             TEXT        NOT NULL,              -- 'csai', 'discussion'
  tenant_id           TEXT        NOT NULL,              -- '' when unattributed
  feature             TEXT        NOT NULL,
  origin              TEXT        NOT NULL,              -- 'tenant' | 'platform'
  provider            TEXT        NOT NULL,              -- 'deepinfra', 'anthropic', 'ollama', ...
  model               TEXT        NOT NULL,
  hosting             TEXT        NOT NULL,              -- 'external' | 'self'
  input_tokens        BIGINT      NOT NULL DEFAULT 0,
  cached_input_tokens BIGINT      NOT NULL DEFAULT 0,
  output_tokens       BIGINT      NOT NULL DEFAULT 0,
  metered             BOOLEAN     NOT NULL,              -- false = the provider reported no usage
  input_chars         BIGINT      NOT NULL DEFAULT 0,    -- for unmetered calls
  output_chars        BIGINT      NOT NULL DEFAULT 0,
  outcome             TEXT        NOT NULL,              -- 'ok' | 'error' | 'cancelled'
  request_id          TEXT);
CREATE INDEX IF NOT EXISTS idx_llm_usage_tenant_ts ON public.llm_usage (tenant_id, ts);
```

- **Model** is the exact model id sent to the provider, recorded on every call (D11). Tracking is per model, not per setting: when `CSAI_EXTRACT_MODELS` lists several models, or a model is changed in configuration partway through a month, each model's calls are recorded and reported separately. Every report groups by provider and model first, then by feature, so each model's tokens can be priced at that model's rate.
- **Provider name** comes from configuration, not from the base URL guessed at call time: a new setting, such as `CSAI_CHAT_PROVIDER_NAME=deepinfra` beside the existing provider settings, because `openai-compatible` says how csai talks to a provider, not who bills for it. `hosting` is `self` for Ollama and any other local endpoint, so the billing system can price self-hosted models at its own compute rate, or at zero.
- **Writing:** one insert per call. Model calls take seconds, so an insert is negligible next to them. The insert is synchronous and best-effort: if it fails, the call is not failed, the miss is logged, and `csai_llm_usage_write_failures_total` is incremented. An AI answer is not refused because of accounting, but a lost record is visible, and the console's `/readyz` reports a non-zero failure count.
- **Retention:** 25 months, the same as the storage measurements. A monthly job removes older rows. One row per call is small, and at current volumes this is thousands of rows a day.
- **The same module in discussion.** Discussion's embedder (`HTTPEmbedder`) records to its own database's `public.llm_usage`, using the same table definition and a copy of csai's recorder module (the platform already copies `metrics.py` verbatim between services). Its model is self-hosted, so this is for completeness and capacity planning, not for passing on costs, and it can come after csai.

#### Reading it

The console gets read-only connections to the two databases, on the same Postgres cluster as the core's: `AMC_CSAI_PG_DATABASE` and `AMC_DISCUSSION_PG_DATABASE`, with host, user and password defaulting to `AMC_CORE_PG_*`. A database that isn't configured is left out, and is named as missing in `coverage.recorders`, so a gap shows up as a gap and not as zero usage.

```sql
SELECT provider, model, hosting, feature, origin,
       count(*)                                  AS calls,
       sum(input_tokens)                         AS input_tokens,
       sum(cached_input_tokens)                  AS cached_input_tokens,
       sum(output_tokens)                        AS output_tokens,
       count(*) FILTER (WHERE NOT metered)       AS unmetered_calls,
       sum(input_chars)  FILTER (WHERE NOT metered) AS unmetered_input_chars,
       sum(output_chars) FILTER (WHERE NOT metered) AS unmetered_output_chars
  FROM public.llm_usage
 WHERE tenant_id = :tenant AND ts >= :from AND ts < :to
 GROUP BY 1, 2, 3, 4, 5, (outcome = 'cancelled');
```

- Results from both services are merged and grouped by provider and model, with a per-feature breakdown. Rows where `outcome = 'cancelled'` go into each model's `cancelled` block and the features' `cancelled_calls`; all other rows go into the main totals. The query adds `AND origin = 'tenant'`, so platform re-indexes are excluded (D7).
- With `series=true`, the same query is also grouped by `date_trunc('day', ts AT TIME ZONE :tz)`.
- **`coverage.first_record`** is the earliest record for the tenant. Token counting starts when this ships, so a window that begins before it gets `final: true` with `first_record` later than `from`, meaning *nothing was recorded before this date*, not *no tokens were used*.
- **Unattributed and platform usage** appear only in the all-tenants call (`GET /v1/accounting/usage`), as two entries beside the tenants (`unattributed`, `platform`), clearly not tenants. That is so the total spend can be checked against the provider's invoice. Neither is ever added to a tenant.

#### Checking against the provider's invoice

The sum of `hosting = external` tokens across all tenants, plus the unattributed and platform-initiated rows, including cancelled calls, should match DeepInfra's monthly usage report to within the unmetered calls. That comparison is the conservation check for this measure (proposal §3): a growing difference means a call path that does not record. The comparison is made **per model**, as DeepInfra's report is, so a gap points at the call path for a specific model. If DeepInfra's response includes a cost figure (some OpenAI-compatible providers send an `estimated_cost` field in `usage`), it can be recorded alongside the tokens, as a check only; billing still prices tokens per model (D11).

## 6. Usage dashboard in the console

A **Usage** page in the deployment console, plus a **Usage** section on each tenant's page. It is for deployment administrators: to see what each tenant uses, to check the numbers before the billing system takes them, and to spot problems in the measurement itself.

### 6.1 Principles

1. **The same numbers as the billing API.** The dashboard calls console routes that run the **same functions** (`accounting.py`, `accounting_store.py`) with the same parameters, and get the same response shapes. A test asserts that the two give identical figures for the same window (§8). An administrator who checks a tenant on the dashboard is looking at what the billing system received, not at a second calculation that might disagree.
2. **Independent of the billing API being on.** Storage measurements and AI usage recording run whether or not `AMC_ACCOUNTING_TOKENS` is set, and the dashboard works on a deployment that has no billing system at all. These are platform metrics first (D2, D12). So the storage scheduler starts unconditionally, not only when the API is mounted. (This changes §5.2 and the `app.py` row in §7.)
3. **Separate credentials, kept apart.** The dashboard's routes are under `/v1/usage/*` and take the administrator's session, never the accounting secret. The accounting routes keep refusing an administrator session (§3.2). The two share code, never a credential.
4. **No personal data here either.** The dashboard shows counts, bytes and tokens, as the API does. It does **not** list who was active. A question about a particular person is answered from the audit ledger in the Security views, where access is already governed and itself audited.
5. **Gaps look like gaps.** A missing storage measurement, a recorder database that isn't configured, or a window before `first_record` is drawn as a break in the chart and named in a notice. It is never drawn as zero. A window that isn't final yet carries a **Not final** badge.

### 6.2 Access

| Role | Can |
|---|---|
| `system_observer` | See the Usage page and every tenant's Usage section; export CSV. |
| anyone else | Nothing. The route is guarded like the other observer pages (`meta: { role: SYSTEM_OBSERVER }`), and the API routes return `403`. |

`system_billing` is not needed to **view** usage. `DEPLOYMENT_MANAGEMENT_INTERFACE.md` §6.1 keeps that role for changing what a customer is billed, which this dashboard cannot do. It writes nothing.

### 6.3 Routes for the dashboard (administrator session)

| Method and path | Same as |
|---|---|
| `GET /v1/usage` | `GET /v1/accounting/usage`, all tenants. Includes the `unattributed` and `platform` AI entries. |
| `GET /v1/usage/tenants/{tenant}` | `GET /v1/accounting/tenants/{tenant}/usage`, always with `series=true`. |
| `GET /v1/usage/tenants/{tenant}/storage/hourly` | Dashboard only: the raw hourly measurements for windows up to 14 days, for the detailed chart. Longer windows use the daily series. |
| `GET /v1/usage/health` | Dashboard only: the measurement health in §6.4.4. |
| `GET /v1/usage/export.csv`, `GET /v1/usage/tenants/{tenant}/export.csv` | The same figures as CSV (§6.4.5). |

Parameters are the API's (`from`, `to`, `tz`), with the same validation, errors and `final` rules (§4.4).

**Caching.** These are aggregate scans, and a dashboard is reloaded far more often than a billing run happens.
- A **final** window's result never changes, so it is cached in memory keyed by tenant, window, `tz` and `method_version`, for as long as the process runs (bounded, least recently used out).
- A window that **isn't final** is cached for 60 seconds.
- The cache is per process and holds only aggregate figures. The **Refresh** button bypasses it.

### 6.4 What the pages show

#### 6.4.1 Period controls (both pages)

- **This month**, **Last month**, **Last 30 days**, and a **custom** from/to.
- A time zone selector, defaulting to UTC, because billing periods are UTC unless a contract says otherwise. The choice is remembered per browser.
- The period and time zone are in the page URL (`?from=…&to=…&tz=…`), so a link to a view can be shared with another administrator.
- **Refresh**, and the badge **Final** or **Not final — still settling** (§4.4).

#### 6.4.2 The Usage page (`/usage`, new item in the console's navigation)

**Tiles**, for all tenants together:
- Tenants measured, with suspended or decommissioned ones counted separately.
- Active users: the **sum of each tenant's peak daily active**, labelled as such. It is not a deployment-wide peak, because tenants peak on different days, and the label says so.
- Storage at the end of the period: **active**, with **deleted** and **renditions** beside it.
- AI tokens on external models: input and output, plus the number of cancelled calls.
- **Unattributed AI calls**, shown in warning colour if there are any. Each one is a code path that doesn't set its context (§5.3).

**Tenant table**, one row per tenant, sortable and filterable by state and by name:

| Column | From |
|---|---|
| Tenant, state | `public.tenants` |
| Peak daily active (and its day), distinct active, members | §5.1 |
| Active, deleted, renditions at end; active peak | §5.2 |
| AI input / output tokens (external models), cancelled calls | §5.3 |
| Flags | Not final; storage coverage below 100%; window starts before AI `first_record` |

Clicking a row opens that tenant's Usage section.

**Charts:**
- **Storage by class**, a stacked bar per tenant (top 15 by total, then *Others*). Shows at a glance which tenants carry deleted or rendition storage out of proportion to their active data, which is what the billing margin has to cover.
- **AI tokens by model**, a stacked bar per tenant, one colour per model. Input and output are separate bars, because they are priced differently (D11).
- **AI spending not billed to tenants:** the `platform` (re-index) and `unattributed` entries per model, so the platform's own AI cost is visible.

#### 6.4.3 A tenant's Usage section (on `/tenants/:id`)

- **Active users per day**: a bar chart over the period with the peak day marked, and members as a reference line, so assigned but unused seats are visible.
- **Storage over time**: a stacked area of active, deleted and renditions. It uses the hourly measurements for windows up to 14 days and the daily peaks beyond that. Missing measurements show as breaks.
- **AI tokens per day**: a stacked bar by model.
- **AI by model and feature**: a table per model with calls, input, cached input and output tokens for each feature, plus a **cancelled** row per model (calls, tokens, unmetered calls and their character counts). Self-hosted models are marked *self-hosted*.
- **File and version counts** per storage class at the end of the period.

#### 6.4.4 Measurement health (on the Usage page)

A panel that is empty when everything is fine. Otherwise it lists:
- tenants with missing storage measurements in the period, and the time of the newest measurement (from `usage_storage_snapshot`);
- recorder databases that aren't configured or can't be reached (`coverage.recorders`);
- AI usage record write failures reported by csai or discussion (`*_llm_usage_write_failures_total`);
- unattributed AI calls, by feature;
- the ratio of unmetered to all calls per model, with cancelled calls shown apart;
- for each tenant, the oldest day still in the ledger, so a period that can no longer be queried for active users (§4.4, `422`) is visible before anyone asks for it.

This is the dashboard form of the conservation checks in the observability proposal (§3): measurement faults surface here before they reach an invoice.

#### 6.4.5 Export

- **Export CSV** on both pages: the tenant table, or one tenant's daily series.
- The figures are exactly those the API returns. The file names the period, the time zone and `method_version` (`usage_2026-11_UTC_m1.csv`).
- Bytes and tokens are exact integers in the CSV. Rounding is for display only.

### 6.5 Presentation

- Bytes are shown in binary units (GiB, TiB), with the exact figure in a tooltip. Tokens are shown as thousands or millions, also with the exact figure on hover. Dates are shown in the selected time zone.
- Charts use the existing `BaseChart.vue`, themed from the console's own colour tokens in both its dark default and light theme. It registers ECharts' `MarkLine` and `MarkPoint` components for the peak marker and the members reference line. Stacked areas use the line chart it already loads.
- Storage class colours and per-model colours stay the same everywhere they appear, on both pages and in every chart.
- The tables scroll horizontally inside their card on a narrow screen; the page does not.

### 6.6 Files

| File | Change |
|---|---|
| `src/admin_master_control/usage_api.py` (new) | The `/v1/usage/*` routes: session auth requiring `SYSTEM_OBSERVER`, the cache, CSV export, the health query. Calls the same functions as `accounting_api.py`. |
| `src/admin_master_control/app.py` | Mount `usage_api` always; start the storage scheduler always (§6.1, item 2). |
| `web/src/services/api.ts` | Typed calls for the usage routes. |
| `web/src/views/UsageView.vue` (new) | The Usage page. |
| `web/src/components/usage/*.vue` (new) | `PeriodPicker`, `UsageTiles`, `TenantUsageTable`, `StorageChart`, `AiTokensChart`, `UsageHealth`, `TenantUsageSection`. |
| `web/src/views/TenantDetailView.vue` | Include `TenantUsageSection`. |
| `web/src/router/index.ts`, `web/src/App.vue` | The `/usage` route (`SYSTEM_OBSERVER`) and its navigation entry. |
| `web/src/components/BaseChart.vue` | Register `MarkLineComponent` and `MarkPointComponent`. |
| `web/src/**/*.spec.ts` | See §8. |

---

## 7. Files to change

| File | Change |
|---|---|
| `src/admin_master_control/config.py` | The `AMC_ACCOUNTING_*` fields, plus parsing and validation for the token list and CIDR list. |
| `src/admin_master_control/accounting.py` (new) | The activity allowlist, actor canonicalisation, the daily peak, the per-class storage window arithmetic. Pure functions. |
| `src/admin_master_control/accounting_store.py` (new) | The read-only SQL against the core, the measurement table, the advisory-locked scheduler. |
| `src/admin_master_control/accounting_api.py` (new) | The router: allowlist and trusted-proxy check, bearer check, rate limit, parameter validation, error mapping. |
| `src/admin_master_control/auth.py` | Refuse the accounting secret on the existing administrator routes. |
| `src/admin_master_control/app.py` | The local accounting-only listener (§3.3) beside the two existing ones. Mount the accounting router when tokens are set: on the local listener always, on the public one only with an allowlist. Start the storage scheduler **always**, since the dashboard needs it with or without the API (§6.1); readiness checks (disabled, short secret, open allowlist, age of the last measurement). |
| `src/admin_master_control/accounting_store.py` | Also: the read-only connections to the csai and discussion databases, and the AI usage query. |
| `src/tests/test_accounting_*.py` (new) | See §8. |
| `README.md` | An accounting section: configuration, rotation, the allowlist, `final`, and the direct-database read (D3). |
| `scripts/Ansible/roles/admin_master_control/…` + group_vars | The three new variables, plus `AMC_CSAI_PG_DATABASE` and `AMC_DISCUSSION_PG_DATABASE`. Check that the nginx `management` vhost sets `X-Forwarded-For` rather than appending to it. |
| **convert_search_ai:** `providers/base.py` | `report_usage()` always records; it takes input, cached input, output, and whether usage was reported. The attribution context variable and its setter. |
| **convert_search_ai:** `providers/chat.py`, `providers/embeddings.py` | Pass cached input tokens; read usage from the embedding responses; record cancelled calls with `outcome = cancelled`, and unmetered calls with character counts; try to read final usage on early close. |
| **convert_search_ai:** `usage_record.py` (new) | The `llm_usage` table, the insert, the failure metric, the monthly retention job. |
| **convert_search_ai:** the entry points (chat WebSocket, headless routes, extraction job runner, prompt builder, indexer, search, reconcile sweep) | Set the attribution context: tenant, feature, origin, request id. |
| **convert_search_ai:** `config.py` + Ansible role | `CSAI_CHAT_PROVIDER_NAME`, `CSAI_EMBEDDING_PROVIDER_NAME`, `CSAI_EXTRACT_PROVIDER_NAME` and a `hosting` flag for each. |
| **discussion_threaded_communication:** `embeddings.py`, a copy of `usage_record.py` | The same recording for comment embeddings. After csai. |

There is **no change to the core**. csai and discussion change only to record AI usage. The shared `metrics.py` stays verbatim; the new counters are registered from `accounting_api.py`.

---

## 8. Tests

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
  - `permission` events and every share-service event, so sharing alone makes no one active;
  - core events that belong to share-link requests, including a removed user's open link being used after removal: that user is not counted.
- **Storage:**
  - classification: a live file's versions are `active`; a file under a deleted folder is `deleted`; a rendition of a live file and of a deleted one are both `renditions`, the latter also in `of_deleted`; an erased file is in no class;
  - the three classes add up to the total, for bytes, files and versions;
  - every version is counted, including two with the same timestamp (`<ts>-N`), and a cull lowers the right class;
  - a top-level file is counted (the root parent case);
  - the time-weighted average, the level carried in from before `from`, gaps in the measurements, and measurements on the boundary.
- **Access:**
  - from outside the allowlist, `403` without the token being checked;
  - an allowlist of several entries, mixing single addresses and ranges, IPv4 and IPv6, admits each and refuses an address in none; an invalid entry refuses every remote call; an empty allowlist leaves `/readyz` green;
  - the local listener admits a call with a valid token and an empty allowlist, and still refuses a bad token;
  - the local listener serves nothing outside `/v1/accounting/*`;
  - on the public listener, a request from the trusted proxy with no `X-Forwarded-For` is refused, and one whose `X-Forwarded-For` is `127.0.0.1` is judged as that address against the allowlist, never as local;
  - with tokens and no allowlist, the public listener returns `404` for accounting routes;
  - the Ansible check fails if a vhost template proxies to the local port;
  - a spoofed `X-Forwarded-For` from an untrusted peer is ignored;
  - a wrong, short or missing token gives an identical `401`;
  - both secrets work during a rotation;
  - an admin JWT is refused here, and the accounting secret is refused on admin routes;
  - with no tokens, `404` on both listeners.
- **AI usage (csai and discussion):**
  - every provider class records exactly one row per call, with the right provider name, model and hosting;
  - two extraction models, or a model changed between calls, produce separate per-model totals;
  - input, cached input and output stay separate (Anthropic and OpenAI-compatible response shapes, streamed and not);
  - embeddings record their tokens; the hash embedder records nothing;
  - a stream closed early records `outcome = cancelled`: with the provider's tokens when the final usage arrived, otherwise as unmetered with character counts and no invented token count;
  - each cancellation path (user stop, page closed, WebSocket or research stream disconnected, headless run cancelled) records `cancelled`, not `ok` or `error`;
  - cancelled calls appear only in the `cancelled` block and `cancelled_calls`, never in the completed totals;
  - a provider error after usage was reported still records, with `outcome = error`;
  - a call with no attribution context records as `unattributed`;
  - a failed insert does not fail the model call, and increments the failure metric;
  - a headless cache hit records nothing, and the headless daily limit still works;
  - **a guard test:** every code path that calls a provider runs inside an attribution context. It replaces the providers with fakes, drives each entry point, and fails on any unattributed record, so a new feature that forgets to set the context fails in CI rather than going unbilled.
- **AI usage (console):** grouping and the per-feature breakdown; platform rows absent from every tenant's figures and present only in the all-tenants `platform` entry; a missing recorder database reported in `coverage`, not as zero; `first_record`; the half-open window; `series` by day in `tz`.
- **Errors:** `422` before retention; `final:false` inside the settle time; the `400` cases.
- **Dashboard API:**
  - for the same window and parameters, `/v1/usage/…` and `/v1/accounting/…` return identical figures (one test per measure);
  - `/v1/usage/*` requires an administrator session with `system_observer` (`401` without, `403` with another role only), and refuses the accounting secret;
  - it works with `AMC_ACCOUNTING_TOKENS` unset, and the storage scheduler runs then too;
  - a final window is served from the cache, a non-final one expires after 60 seconds, and Refresh bypasses both;
  - the CSV export carries exact integers and the period, time zone and `method_version` in its name;
  - the health route reports a missing measurement, an unconfigured recorder, unattributed calls and write failures.
- **Dashboard UI** (vitest, in the style of `TenantsView.spec.ts`):
  - the route is guarded by `system_observer`, and the navigation entry is hidden without it;
  - the period controls write and read the URL, and **This month** and **Last month** compute the right boundaries in the selected time zone, including across a DST change;
  - a missing measurement is drawn as a break, never as zero, and a coverage or `first_record` notice appears;
  - **Not final** appears for a settling window;
  - the summed peak tile is labelled as a sum of peaks;
  - unattributed AI calls turn the tile to warning colour;
  - byte and token formatting, with exact values in tooltips;
  - the health panel is empty when everything is fine.

**Live test** against the dev stack (`FE_PASS=… tests/test_e2e_accounting.sh`):
1. User A works through the web API.
2. User B works **only** over WebDAV with a service credential.
3. User C, a tenant admin, only changes a role.
4. Check that A and B count on that day and C does not, and that the `svc-*` worker activity triggered by the uploads does not count.
5. Upload a file and add a second version: `active` grows by both versions. Generate a preview: `renditions` grows and `active` does not change. Delete the file: its versions move from `active` to `deleted`, and its preview stays in `renditions` and appears in `of_deleted`. Restore it: everything moves back. Cull the old version: `active` drops by that version. At every step the classes add up to the total.
6. Time a one-month window on the dev ledger.
7. AI usage, with csai pointed at a fake OpenAI-compatible endpoint that returns known usage figures: ask one chat question, run one headless extraction, upload one document (indexing embeddings), and run one search. Check that `/ai` reports exactly the fake's tokens per feature, with input, cached input and output kept separate. Then cancel a chat mid-answer and check it appears once in that model's `cancelled` block and in the chat feature's `cancelled_calls`, and not in the completed totals. Run it once with the fake sending a final usage chunk after the cancel, and once without (an unmetered cancelled call).

**Before the first billed period:** correct the stale sizes in production (§2.4). This needs a separate go-ahead.

---

## 9. Order of work

Everything is built on one branch name, `feat/usage-accounting-api`, in each repo it touches: admin_master_control, convert_search_ai, discussion_threaded_communication, scripts. It is released as **one** solution (D8).

1. Config, the allowlist, the token check and an empty router, with the access tests. This is the security boundary of the API.
2. Active users. Check the allowlist and the share-link rule against **real** events from the dev ledger, then build the daily peak and its tests.
3. Storage: the classifying query, the table and scheduler, the per-class window arithmetic, the live call.
4. AI usage recording in csai: the table, `report_usage()` always recording, the embedding providers, the attribution context at every entry point including `origin = platform` on re-indexes, the guard test. Then the same recording in discussion.
5. The console's AI usage endpoint.
6. The batch endpoint, readiness, metrics, README.
7. The usage dashboard: the `/v1/usage/*` routes and their tests first, then the Usage page, the tenant section, the health panel and export.
8. Ansible variables and the nginx header check. Deploy everything to dev, run the live test, and compare the dashboard against the API for the live test's tenant.
9. Review, then merge each repo's branch to its default branch and deploy all of it together when you ask: csai, discussion and the console in one release. AI usage recording starts in production at that release. The API stays disabled until the secret is set in the vault. It then answers local callers; remote callers also need allowlist entries.

---

## 10. Still open

- **Which addresses go in the allowlist** (a deployment setting, not a design question). `AMC_ACCOUNTING_ALLOWED_CIDRS` must list the public IP addresses that requests to this API come from. This is only needed for a billing system that calls from **another machine**; localhost is always allowed (D13). Nothing in the build waits on it: the API stays off until the setting is filled in at deploy time. Once a billing system is chosen:
  - **A script or service on our own server**, such as a Stripe integration: **nothing to list.** It calls the local listener (§3.3, D13). This is expected to be the usual case.
  - **A hosted billing service** calls the API: list the outgoing IPs it publishes.
  - **A hosted service with changing or unpublished addresses**, or one that expects usage to be **sent** to it: run a small job on our own server that reads this API through the local listener and passes the figures on. Nothing needs listing. The API is the same in every case.
- **How often DeepInfra reports usage for a cancelled stream.** Cancelled calls are tracked either way (D12); this decides how many of them carry token counts and how many only character counts (§5.3). Measured during implementation.

---

## 11. Implementation notes (2026-11-28)

Built on `feat/usage-accounting-api` in admin_master_control, convert_search_ai, discussion_threaded_communication and scripts. Where the code differs from the plan above, the code is right and this says why:

- **Who counts as active is decided by door as well as category.** Feature services (csai, discussion, difference, folder_actions) act under the user's name, and so do the core's events on their behalf, so counting by category alone made every user with a background index or comparison active every day. An event counts only if it came through a door a person operates: `http_bridge`, `rest`, `webdav_bridge` (seen through the core's events, which carry the calling service's id), `mcp` and `bcf` (`accounting.USER_DOORS`). `share` (D9) and `ldapadmin` (D5) are excluded by the same rule. `grpc`, a core call with no service identity, is excluded by default and can be added on a dev stack with `AMC_ACCOUNTING_USER_DOORS`.
- **`token_refresh` does not count.** An idle open tab refreshes its token all day. Sign-in counts as `login_success`, `mfa_success`, `integration_exchange` and `sso_redeem`.
- **`members_now`, not `members_at_end`.** LDAP keeps no history, so membership can only be reported as it is now.
- **The ledger floor comes from audit_service's archive catalog** (`public.audit_archive_segments.cutoff`). The oldest row still in the table is not used: for a young tenant that is just its first event.
- **AI attribution.** No code path calls a model while building a prompt set, so `prompt_builder` is reserved and prompt-set test runs record as `extract`. No re-index after an embedding model change exists yet; the reconcile walk and the startup sweep are the platform re-indexes. Discussion also records its search query embeddings as `query`.
- **nginx appends to `X-Forwarded-For`** (`$proxy_add_x_forwarded_for`). The console believes only the last entry, which is the one nginx wrote, so no nginx change was needed.
- **docker_unified does not run the console,** so it has no second port to add.
- **`accounting_service.py`** holds the one `UsageService` both doors call; the UI's tiles and table live in `UsageView.vue` rather than separate components.
- **The storage query** joins the bin set instead of `IN (subquery)`: 0.2 s instead of 8.8 s on the largest dev tenant. An independent ancestor-walk query gave identical totals per class.

**Found while testing, not fixed here:** the dev audit consumer has been stuck since 2026-09-22 on one accountability record whose `source_iface` (`cli:e2e_1790112576`, 18 characters) does not fit `audit_log.source_iface VARCHAR(16)`. It is retried forever, so nothing after it was written to the default tenant's audit log. Production's service ids are all 16 characters or fewer today, but any longer one would stop the drain the same way.
