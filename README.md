<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/logo-dark-bg.svg">
    <img src="assets/branding/logo-light-bg.svg" alt="FileEngine logo" width="160">
  </picture>
</p>

# admin_master_control

> ⚠️ **Scaffold only.** The specification is complete and under review; no
> capability is implemented. `/readyz` is red until the deployment meets the
> conditions in §7 of the proposal, which is deliberate.

FileEngine's **deployment-tier** administration application — the tier above
every tenant. It exists to let a system administrator see the whole platform and
make the decisions the platform cannot make for itself.

Read [`design_documents/PROPOSAL_system_administration_application.md`](design_documents/PROPOSAL_system_administration_application.md)
first; [`DEPLOYMENT_MANAGEMENT_INTERFACE.md`](design_documents/DEPLOYMENT_MANAGEMENT_INTERFACE.md)
holds the scoping and the administrator role tier, and
[`PROPOSAL_platform_observability.md`](design_documents/PROPOSAL_platform_observability.md)
the metrics, reports and metering.

## The two sentences that govern every change here

1. **This is the first door that reads across the tenant boundary on purpose**,
   so it inherits nothing from the doors that read one tenant. That boundary has
   been crossed once before in this platform; a mistake here is not a rendering
   bug.
2. **It observes and records decisions.** It executes nothing destructive, holds
   no cloud credential, never reads file content, and never impersonates a
   tenant. The gap between *approved* and *done* is the design.

## Where it sits

| | |
|---|---|
| Ports | API `:8103`, monitoring `:8104` — **loopback-only**, per the platform rule for unauthenticated `/healthz` `/readyz` `/metrics` |
| Hostname | `system.<base>` — a plain vhost like `docs.<base>`, never a `<tenant>.<base>` pattern |
| Reads | the audit **ledger** for content and the stream for latency; LDAP, `ldap_manager` and service health for the state the queue cannot carry |
| Writes | its own queue state. Nothing else, anywhere |
| Auth | `system_*` LDAP roles defined outside every tenant OU, MFA mandatory, a token audience distinct from every tenant door |

## Prerequisites, which are not this repo's work

§7 of the proposal. Three of the four are defects that exist today regardless of
whether this is ever built, and the first is **blocking**:

1. `LDAPAuthenticator::extractRolesFromGroups` falls back through search bases
   including the directory root, so a `system_*` group would sit inside the path
   a tenant login already walks. Tenant-context resolution must refuse the
   prefix outright **before the first such role is created**.
2. Deployment roles must be stripped at every tenant door.
3. A global rule scope in `audit_service`, without which cross-tenant detection
   has nothing to show.
4. A real `AdminNotifier` — today it logs a mandatory admin email and sends none.

## Develop

```bash
pip install -e ".[dev]"
cp .env.example .env            # fill in; /readyz tells you what is missing
pytest src/tests -q
admin-master-control            # API :8103, monitoring :8104
```

## Usage accounting

Per-tenant usage for an external billing system, and a **Usage** dashboard for
administrators. Design and decisions: [`design_documents/PLAN_usage_accounting_api.md`](design_documents/PLAN_usage_accounting_api.md).

What is reported, per tenant and window (`from`, `to`, `tz`; half-open):

- **Active users:** peak daily active and distinct active. A person is active on a
  day they read or changed files, or signed in, through a door a person uses
  (web/REST, WebDAV, MCP, BCF). Administration, sharing, share-link use and the
  platform's own services never count (`accounting.py`, `USER_DOORS`).
- **Storage:** logical bytes, files and versions in three classes: **active**
  (every version of every live file), **deleted** (the bin), **renditions**. It is
  measured hourly into this console's own database.
- **AI usage:** tokens per provider and model, then feature, from csai's and
  discussion's `public.llm_usage`. Cancelled calls are reported apart. Platform
  re-indexes are never a tenant's.

### Two doors, one calculation

| | Billing API `/v1/accounting/*` | Dashboard `/v1/usage/*` |
|---|---|---|
| Credential | `AMC_ACCOUNTING_TOKENS` bearer secret | administrator session, `system_observer` |
| Where | **local listener** `:8106` (loopback-published, never proxied); public listener only with an allowlist | public listener (the UI) |
| When | only when a secret is set | always |

Both call `UsageService`, so the dashboard shows exactly what billing received.
Neither credential works on the other's routes.

### Configuration

| Variable | |
|---|---|
| `AMC_ACCOUNTING_TOKENS` | Comma-separated secrets, each 32+ characters (`openssl rand -base64 48`). Two while rotating. Empty = billing API off. Each call logs the secret's 8-character fingerprint, never the secret. |
| `AMC_ACCOUNTING_ALLOWED_CIDRS` | Optional. Addresses or ranges (IPv4/IPv6) allowed to call **remotely**, through nginx. Localhost needs no entry: a caller on this host uses the local listener. |
| `AMC_ACCOUNTING_TRUSTED_PROXIES` | The nginx peer, as seen inside the container. `X-Forwarded-For` is believed from it alone, last entry only; a request from it without the header is refused. |
| `AMC_ACCOUNTING_LOCAL_HOST` / `_PORT` | The local listener. Default `127.0.0.1:8106`; the container binds `0.0.0.0` and publishes on the host's loopback. Port `0` disables it. |
| `AMC_CSAI_PG_DATABASE`, `AMC_DISCUSSION_PG_DATABASE` | The recorders' databases, read with the `AMC_CORE_PG_*` credentials. Unset = reported as missing in `coverage`, never as zero usage. |
| `AMC_ACCOUNTING_MAX_WINDOW_DAYS` (93), `_SETTLE_MINUTES` (15), `_RATE_PER_MINUTE` (60), `_SNAPSHOT_INTERVAL_S` (3600), `AMC_USAGE_RETENTION_MONTHS` (25) | Limits and cadence. |
| `AMC_ACCOUNTING_USER_DOORS` | Overrides which interfaces count as a person. For a dev stack whose doors run without service tokens, add `grpc`; never in production. |

### Reads the core's tables directly

An exception to "reads through APIs" (plan D3): the activity and storage figures
are aggregate queries over the core's `audit_log`, `files` and `versions`, on the
read-only `AMC_CORE_PG_*` connection. No API offers those aggregates, and the
tables are the source of truth. The activity history is limited to what the
audit log still holds in Postgres (two months). An earlier window is refused
with `422 window_outside_retained_ledger` rather than undercounted. So a billing
system should pull each period promptly and keep what it receives.

## Status

Scaffold: config, the two listeners, readiness, and the metrics module shared
verbatim across the estate. No routers are mounted, and a test asserts that —
an application at this tier with no routes is safe, and one with speculative
routes is not.

## License

Copyright (C) 2026 James Hickman <james@rationalboxes.com>

Licensed under the **GNU Affero General Public License, version 3 (or later)** —
see [LICENSE](LICENSE).
