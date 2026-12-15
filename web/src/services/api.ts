// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// One module per concern would be six files that each wrap two calls. The API is
// small and flat; this stays flat with it.

import { http } from './client'

// ── the door ───────────────────────────────────────────────────────────────

/** What a correct password buys: a challenge, and which kind. */
export type LoginStep = 'verify' | 'enroll'

export interface Challenge {
  status: LoginStep
  challenge_token: string
  methods: string[]
  expires_in: number
  detail?: string
}

export interface Session {
  token: string
  subject: string
  roles: string[]
  amr: string[]
  can_grant?: boolean
  status?: string
  recovery_codes?: string[]
}

export const auth = {
  /** Step one. Resolves to a Challenge on 401 — which is the normal path. */
  async password(subject: string, password: string): Promise<Challenge | Session> {
    try {
      const r = await http.post<Session>('/v1/auth/token', { subject, password })
      // Only reachable when the requirement has been switched off
      // (AMC_REQUIRE_MFA=false). Kept rather than treated as impossible, because
      // it is a supported configuration and the console should work in it.
      return r.data
    } catch (e: any) {
      const body = e?.response?.data
      if (e?.response?.status === 401 && body?.challenge_token) {
        return body as Challenge
      }
      throw e
    }
  },

  async verify(challenge_token: string, code: string, method = 'totp'): Promise<Session> {
    const r = await http.post<Session>('/v1/auth/mfa/verify', { challenge_token, code, method })
    return r.data
  },

  async enrollBegin(challenge_token: string) {
    const r = await http.post<{
      status: string
      otpauth_uri: string
      secret: string
      issuer: string
      account: string
      challenge_token: string
    }>('/v1/auth/mfa/enroll/begin', { challenge_token })
    return r.data
  },

  async enrollComplete(challenge_token: string, code: string): Promise<Session> {
    const r = await http.post<Session>('/v1/auth/mfa/enroll/complete', { challenge_token, code })
    return r.data
  },

  async whoami() {
    const r = await http.get<{ subject: string; roles: string[]; amr: string[]; can_grant: boolean }>(
      '/v1/whoami',
    )
    return r.data
  },
}

// ── tenants (§3.4a) ────────────────────────────────────────────────────────

/** One subdomain's certificate. `ok` is false for `expiring` — see `serving`. */
export interface CertCheck {
  hostname: string
  state: 'valid' | 'expiring' | 'expired' | 'wrong_host' | 'untrusted' | 'absent'
    | 'unreachable'
  /** Trusted, covers the host, and comfortably in date. `expiring` is NOT ok. */
  ok: boolean
  /** Working right now, whatever happens next — true for `expiring` too. */
  serving: boolean
  detail: string
  subject: string
  issuer: string
  covers: string[]
  not_after: string
  days_remaining: number | null
}

export interface TlsVerdict {
  ok: boolean
  serving: boolean
  soonest_expiry_days: number | null
  blocking_reason: string
  checked_at: string
  checks: CertCheck[]
}

export interface DnsCheck {
  hostname: string
  ok: boolean
  resolved: string[]
  expected: string
  detail: string
}

export interface TenantView {
  tenant_id: string
  /** The human-readable name, for billing and high-level operations.
   *
   * Falls back to `tenant_id` server-side so there is always something to print —
   * but it is NEVER an identifier. Anything that looks a tenant up uses
   * `tenant_id`, which is immutable because it reaches a hostname, a Postgres
   * schema, an LDAP DN and a file path.
   */
  display_name: string
  has_display_name: boolean
  schema_name: string
  /** The REGISTRY's lifecycle state — the same value the doors compare against. */
  state: string
  /** Whether a login is admitted, which is `state === 'live'` and nothing else. */
  admits_logins: boolean
  /** THE SERVER'S JUDGEMENT on the DNS gate. Never recomputed here. */
  may_provision: boolean
  /** A run failed and a person may queue another. THE SERVER'S judgement too. */
  may_retry?: boolean
  gate_cleared: boolean
  /** False for every tenant that predates this console — the normal case. */
  requested_here: boolean
  /** What the DOORS resolve this id to: the part before the first hyphen. */
  base_tenant_id: string
  /** False when the id contains a hyphen, so no request can ever arrive for it. */
  reachable_by_hostname: boolean
  /** Set on an unreachable row: the tenant whose hostname takes its traffic, or ''. */
  shadowed_by?: string
  created_at: string
  state_since: string
  state_by: string
  state_note: string
  base_domain: string
  address: string
  initial_admin: string
  requested_by: string
  hostnames: string[]
  records: { name: string; type: string; value: string; zone_line: string }[]
  dns?: { ok: boolean; authoritative: boolean; blocking_reason: string; checks: DnsCheck[] }
  tls?: TlsVerdict
  override?: { by: string; reason: string }
  failure?: { step: string; detail: string; retry_safe: boolean }
  job_id?: string
  /** Plan features switched on for this tenant, e.g. `['aec']`. */
  features: string[]
  /** The AEC coordination features (Project plan): BCF hub + API, 3D model diff. */
  aec: boolean
}

export const tenants = {
  async list() {
    const r = await http.get<{ tenants: TenantView[] }>('/v1/tenants')
    return r.data.tenants
  },
  async get(id: string) {
    const r = await http.get<TenantView>(`/v1/tenants/${encodeURIComponent(id)}`)
    return r.data
  },
  async request(body: {
    tenant_id: string
    base_domain: string
    address: string
    initial_admin: string
    display_name?: string
  }) {
    const r = await http.post<TenantView>('/v1/tenants', body)
    return r.data
  },
  /** Rename the LABEL. Never the identifier. */
  async setDisplayName(id: string, display_name: string) {
    const r = await http.put<TenantView>(
      `/v1/tenants/${encodeURIComponent(id)}/display-name`, { display_name })
    return r.data
  },
  /** Switch one plan feature on or off. The services read it within a minute. */
  async setFeature(id: string, feature: string, enabled: boolean) {
    const r = await http.put<TenantView>(
      `/v1/tenants/${encodeURIComponent(id)}/features/${encodeURIComponent(feature)}`,
      { enabled })
    return r.data
  },
  /** Suspend (`suspended`) or resume (`live`). `confirm` is the tenant id typed,
   *  which the server requires to suspend. */
  async setState(id: string, state: 'live' | 'suspended', reason: string, confirm = '') {
    const r = await http.post<TenantView>(
      `/v1/tenants/${encodeURIComponent(id)}/state`, { state, reason, confirm })
    return r.data
  },
  async dnsCheck(id: string) {
    const r = await http.post<TenantView>(`/v1/tenants/${encodeURIComponent(id)}/dns-check`)
    return r.data
  },
  /** DNS **and** TLS, on every subdomain. The "is this actually live" operation. */
  async verify(id: string) {
    const r = await http.post<TenantView>(`/v1/tenants/${encodeURIComponent(id)}/verify`)
    return r.data
  },
  async dnsOverride(id: string, reason: string) {
    const r = await http.post<TenantView>(`/v1/tenants/${encodeURIComponent(id)}/dns-override`, {
      reason,
    })
    return r.data
  },
  async provision(id: string) {
    const r = await http.post<{ job: Record<string, unknown>; tenant: TenantView }>(
      `/v1/tenants/${encodeURIComponent(id)}/provision`,
    )
    return r.data
  },
  async jobs() {
    const r = await http.get<{ jobs: Record<string, any>[] }>('/v1/provisioning-jobs')
    return r.data.jobs
  },
}

// ── administrators (§6.3) ──────────────────────────────────────────────────

export const administrators = {
  async list() {
    const r = await http.get<Record<string, any>>('/v1/administrators')
    return r.data
  },
  async history(subject: string) {
    const r = await http.get<Record<string, any>>(
      `/v1/administrators/${encodeURIComponent(subject)}/history`,
    )
    return r.data
  },
  async roles() {
    const r = await http.get<Record<string, any>>('/v1/roles')
    return r.data
  },
  async grant(subject: string, role: string, reason: string) {
    const r = await http.post('/v1/grants', { subject, role, reason })
    return r.data
  },
  async revoke(subject: string, role: string, reason: string) {
    const r = await http.post('/v1/revocations', { subject, role, reason })
    return r.data
  },
}

// ── the cross-tenant security view (§3.4) ──────────────────────────────────

export const security = {
  async incidents(params: Record<string, string | number> = {}) {
    const r = await http.get<Record<string, any>>('/v1/security/incidents', { params })
    return r.data
  },
  async campaigns() {
    const r = await http.get<Record<string, any>>('/v1/security/campaigns')
    return r.data
  },
  async queue(params: Record<string, string | number> = {}) {
    const r = await http.get<Record<string, any>>('/v1/security/queue', { params })
    return r.data
  },
  async backlog() {
    const r = await http.get<Record<string, any>>('/v1/security/backlog')
    return r.data
  },
  async item(id: number | string) {
    const r = await http.get<Record<string, any>>(`/v1/security/queue/${id}`)
    return r.data
  },
  /** One move along the procedure. No `actor` — the server takes it from the token. */
  async transition(body: {
    incident_id: number
    state: string
    reason?: string
    counterparty?: string
    evidence?: string
  }) {
    const r = await http.post('/v1/security/queue/transition', body)
    return r.data
  },
}

export const redactions = {
  async register() {
    const r = await http.get<Record<string, any>>('/v1/redactions')
    return r.data
  },
}

// ── usage (PLAN_usage_accounting_api.md §6) ────────────────────────────────
//
// The same figures the billing API returns, read with an administrator session.
// The UI formats them and never recomputes one: a second implementation here is
// how the dashboard and the invoice would come to disagree.

export interface UsagePeriod {
  from: string
  to: string
  tz: string
}

export interface StoragePeak {
  value: number
  at: string
}

export interface StorageClassBlock {
  at_end: number | null
  peak: StoragePeak | null
  average: number | null
  files_at_end: number | null
  versions_at_end: number | null
  of_deleted?: { at_end: number | null }
}

export interface StorageUsage {
  unit: string
  active: StorageClassBlock
  deleted: StorageClassBlock
  renditions: StorageClassBlock
  total: { at_end: number | null; peak: StoragePeak | null; average: number | null }
  coverage: {
    expected_measurements: number
    present: number
    level_entering_window: boolean
    window_seconds: number
  }
  series?: Array<{ day: string; active: number | null; deleted: number | null;
                   renditions: number | null; total: number | null }>
}

export interface UsersUsage {
  peak_daily_active?: { value: number; day: string | null }
  distinct_active?: number
  members_now?: number | null
  excluded_actors?: { service: number; external_share: number }
  unresolved_actors?: number
  series?: Array<{ day: string; active: number }>
  /** Present instead of the figures when the window predates the ledger. */
  error?: string
  earliest_from?: string
}

export interface TokenTotals {
  calls: number
  input_tokens: number
  cached_input_tokens: number
  output_tokens: number
  unmetered_calls: number
  unmetered_input_chars: number
  unmetered_output_chars: number
}

export interface ModelUsage extends TokenTotals {
  provider: string
  model: string
  hosting: string
  cancelled: TokenTotals
  by_feature: Record<string, TokenTotals & { cancelled_calls: number }>
}

export interface AiUsage {
  by_model: ModelUsage[]
  coverage: { recorders: string[]; missing: Record<string, string>; first_record?: string | null }
  series?: Array<{ day: string; provider: string; model: string; calls: number;
                   input_tokens: number; cached_input_tokens: number; output_tokens: number;
                   cancelled_calls: number }>
}

export interface TenantUsage {
  tenant: string
  state: string
  users: UsersUsage
  storage: StorageUsage
  ai: AiUsage
  final?: boolean
  window?: UsagePeriod
  method_version?: string
}

export interface UsageOverview {
  window: UsagePeriod
  final: boolean
  method_version: string
  computed_at: string
  tenants: TenantUsage[]
  not_tenants: { platform: AiUsage; unattributed: AiUsage }
}

export interface UsageHealth {
  ok: boolean
  problems: Array<Record<string, any> & { kind: string }>
  tenants: Array<{ tenant: string; measurements: number; expected: number;
                   newest_measurement: string | null; ledger_floor: string | null }>
}

function usageParams(p: UsagePeriod, refresh = false) {
  return { from: p.from, to: p.to, tz: p.tz, ...(refresh ? { refresh: '1' } : {}) }
}

/** Save a CSV the server produced. Fetched with the session header, so it cannot
 *  be a plain link; the file's name is the server's. */
async function downloadCsv(url: string, p: UsagePeriod) {
  const r = await http.get<Blob>(url, { params: usageParams(p), responseType: 'blob' })
  const cd = String(r.headers['content-disposition'] ?? '')
  const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? 'usage.csv'
  const href = URL.createObjectURL(r.data)
  const a = document.createElement('a')
  a.href = href
  a.download = name
  a.click()
  URL.revokeObjectURL(href)
}

export const usage = {
  async overview(p: UsagePeriod, refresh = false) {
    const r = await http.get<UsageOverview>('/v1/usage', { params: usageParams(p, refresh) })
    return r.data
  },
  async health(p: UsagePeriod, refresh = false) {
    const r = await http.get<UsageHealth>('/v1/usage/health', { params: usageParams(p, refresh) })
    return r.data
  },
  async tenant(tenant: string, p: UsagePeriod, refresh = false) {
    const r = await http.get<TenantUsage>(`/v1/usage/tenants/${encodeURIComponent(tenant)}`,
                                          { params: usageParams(p, refresh) })
    return r.data
  },
  async hourly(tenant: string, p: UsagePeriod) {
    const r = await http.get<{ measurements: Array<{ at: string; active: number; deleted: number;
                                                     renditions: number; total: number }> }>(
      `/v1/usage/tenants/${encodeURIComponent(tenant)}/storage/hourly`,
      { params: usageParams(p) })
    return r.data.measurements
  },
  exportAll(p: UsagePeriod) {
    return downloadCsv('/v1/usage/export.csv', p)
  },
  exportTenant(tenant: string, p: UsagePeriod) {
    return downloadCsv(`/v1/usage/tenants/${encodeURIComponent(tenant)}/export.csv`, p)
  },
}
