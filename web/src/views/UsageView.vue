<!--
  Copyright (C) 2026 James Hickman
  SPDX-License-Identifier: AGPL-3.0-or-later
-->
<script setup lang="ts">
/**
 * Usage across every tenant (PLAN_usage_accounting_api.md §6.4.2).
 *
 * The figures are the billing API's, unchanged. This page sorts, sums for the
 * tiles, and draws; it never derives a billed number of its own. A gap in the
 * measurements is shown as a gap and named, never drawn as zero.
 */
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import BaseChart from '@/components/BaseChart.vue'
import PeriodPicker from '@/components/usage/PeriodPicker.vue'
import UsageHealth from '@/components/usage/UsageHealth.vue'
import { usePeriod } from '@/components/usage/usePeriod'
import { apiError } from '@/services/client'
import { usage, type ModelUsage, type TenantUsage, type UsageHealth as Health,
         type UsageOverview } from '@/services/api'
import { cssVar, exact, formatBytes, formatCount, modelToken, showDay,
         STORAGE_TOKEN } from '@/services/usageFormat'

const { period, key } = usePeriod()
const data = ref<UsageOverview | null>(null)
const health = ref<Health | null>(null)
const errors = ref<Record<string, string>>({})
const loading = ref(true)
const query = ref('')
const stateFilter = ref('')
const sortBy = ref<'tenant' | 'active' | 'users' | 'ai'>('active')

async function load(refresh = false) {
  loading.value = true
  errors.value = {}
  await Promise.all([
    usage.overview(period.value, refresh).then((d) => (data.value = d))
      .catch((e) => { data.value = null; errors.value.overview = apiError(e) }),
    usage.health(period.value, refresh).then((h) => (health.value = h))
      .catch((e) => { health.value = null; errors.value.health = apiError(e) }),
  ])
  loading.value = false
}
watch(key, () => load(), { immediate: true })

// ── tiles ──────────────────────────────────────────────────────────────────

const rows = computed<TenantUsage[]>(() => data.value?.tenants ?? [])
const live = computed(() => rows.value.filter((t) => t.state === 'live'))
const notLive = computed(() => rows.value.length - live.value.length)

/** A SUM OF PEAKS. Tenants peak on different days, so this is not a deployment
 *  peak, and the tile says so. */
const sumOfPeaks = computed(() =>
  rows.value.reduce((n, t) => n + (t.users.peak_daily_active?.value ?? 0), 0))

function sumStorage(cls: 'active' | 'deleted' | 'renditions'): number | null {
  let n = 0
  let any = false
  for (const t of rows.value) {
    const v = t.storage[cls]?.at_end
    if (v !== null && v !== undefined) { n += v; any = true }
  }
  return any ? n : null
}

function external(models: ModelUsage[]) {
  let i = 0, o = 0, c = 0
  for (const m of models) {
    if (m.hosting === 'external') { i += m.input_tokens; o += m.output_tokens }
    c += m.cancelled.calls
  }
  return { i, o, c }
}
const aiTotals = computed(() => external(rows.value.flatMap((t) => t.ai.by_model)))
const unattributedCalls = computed(() =>
  (data.value?.not_tenants.unattributed.by_model ?? [])
    .reduce((n, m) => n + m.calls + m.cancelled.calls, 0))

// ── table ──────────────────────────────────────────────────────────────────

const shown = computed(() => {
  const q = query.value.trim().toLowerCase()
  const list = rows.value.filter((t) =>
    (!q || t.tenant.toLowerCase().includes(q)) && (!stateFilter.value || t.state === stateFilter.value))
  const val = (t: TenantUsage): number | string => {
    if (sortBy.value === 'tenant') return t.tenant
    if (sortBy.value === 'users') return t.users.peak_daily_active?.value ?? -1
    if (sortBy.value === 'ai') { const e = external(t.ai.by_model); return e.i + e.o }
    return t.storage.active.at_end ?? -1
  }
  return [...list].sort((a, b) => {
    const x = val(a), y = val(b)
    if (typeof x === 'string') return x.localeCompare(String(y))
    return (y as number) - (x as number)
  })
})
const states = computed(() => [...new Set(rows.value.map((t) => t.state))].sort())

function flags(t: TenantUsage): string[] {
  const out: string[] = []
  const cov = t.storage.coverage
  if (cov && cov.present < cov.expected_measurements) {
    out.push(`storage ${cov.present}/${cov.expected_measurements}`)
  }
  const first = t.ai.coverage.first_record
  if (data.value && first && first > data.value.window.from) out.push('AI counted from ' + showDay(first, period.value.tz))
  if (t.ai.coverage.missing && Object.keys(t.ai.coverage.missing).length) out.push('AI recorder missing')
  if (t.users.error) out.push('users: before retained ledger')
  return out
}

// ── charts ─────────────────────────────────────────────────────────────────

const TOP = 15

const storageOption = computed(() => {
  const ranked = [...rows.value].sort((a, b) =>
    (b.storage.total.at_end ?? 0) - (a.storage.total.at_end ?? 0))
  const top = ranked.slice(0, TOP)
  const rest = ranked.slice(TOP)
  const names = [...top.map((t) => t.tenant), ...(rest.length ? ['Others'] : [])]
  const series = (['active', 'deleted', 'renditions'] as const).map((cls) => ({
    name: cls,
    type: 'bar',
    stack: 'storage',
    itemStyle: { color: cssVar(STORAGE_TOKEN[cls]) },
    data: [
      ...top.map((t) => t.storage[cls].at_end),
      ...(rest.length ? [rest.reduce((n, t) => n + (t.storage[cls].at_end ?? 0), 0)] : []),
    ],
  }))
  return {
    legend: {},
    tooltip: { trigger: 'axis', valueFormatter: (v: number | null) => `${formatBytes(v)} (${exact(v)} bytes)` },
    xAxis: { type: 'category', data: names, axisLabel: { rotate: names.length > 6 ? 30 : 0 } },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => formatBytes(v) } },
    series,
  }
})

function tokensByModelOption(models: Array<{ tenant: string; m: ModelUsage }>, tenants: string[]) {
  const modelNames = [...new Set(models.map((x) => `${x.m.provider}/${x.m.model}`))].sort()
  const series: any[] = []
  for (const name of modelNames) {
    for (const kind of ['input', 'output'] as const) {
      series.push({
        name: `${name} ${kind}`,
        type: 'bar',
        stack: kind,
        itemStyle: { color: cssVar(modelToken(name)), opacity: kind === 'output' ? 0.6 : 1 },
        data: tenants.map((t) => {
          const hit = models.find((x) => x.tenant === t && `${x.m.provider}/${x.m.model}` === name)
          return hit ? (kind === 'input' ? hit.m.input_tokens : hit.m.output_tokens) : 0
        }),
      })
    }
  }
  return {
    legend: { type: 'scroll' },
    tooltip: { trigger: 'axis', valueFormatter: (v: number) => `${formatCount(v)} (${exact(v)})` },
    xAxis: { type: 'category', data: tenants },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => formatCount(v) } },
    series,
  }
}

const aiOption = computed(() => {
  const ranked = [...rows.value].filter((t) => t.ai.by_model.length)
    .sort((a, b) => { const x = external(b.ai.by_model), y = external(a.ai.by_model); return (x.i + x.o) - (y.i + y.o) })
    .slice(0, TOP)
  return tokensByModelOption(ranked.flatMap((t) => t.ai.by_model.map((m) => ({ tenant: t.tenant, m }))),
                             ranked.map((t) => t.tenant))
})

const notBilledOption = computed(() => {
  const nt = data.value?.not_tenants
  if (!nt) return null
  const models = [
    ...nt.platform.by_model.map((m) => ({ tenant: 'platform (re-index)', m })),
    ...nt.unattributed.by_model.map((m) => ({ tenant: 'unattributed', m })),
  ]
  return models.length ? tokensByModelOption(models, ['platform (re-index)', 'unattributed']) : null
})

const exporting = ref(false)
async function exportCsv() {
  exporting.value = true
  try { await usage.exportAll(period.value) } catch (e) { errors.value.export = apiError(e) }
  exporting.value = false
}
</script>

<template>
  <div>
    <h1>Usage</h1>
    <p class="sub">The figures the billing API reports, for every tenant. Nothing here changes what anyone is billed.</p>

    <PeriodPicker v-model="period" :final="data ? data.final : null" :busy="loading"
                  @refresh="load(true)" />

    <div v-if="errors.overview" class="notice bad">{{ errors.overview }}</div>
    <p v-else-if="loading && !data" class="empty">Loading…</p>

    <template v-if="data">
      <section class="tiles">
        <div class="tile card">
          <span class="n">{{ live.length }}</span>
          <span class="l">Tenants measured</span>
          <span class="h">{{ notLive }} not live (suspended, decommissioned, other)</span>
        </div>
        <div class="tile card" data-test="tile-users">
          <span class="n">{{ sumOfPeaks }}</span>
          <span class="l">Active users — sum of each tenant's peak day</span>
          <span class="h">Tenants peak on different days, so this is not a deployment-wide peak</span>
        </div>
        <div class="tile card">
          <span class="n" :title="exact(sumStorage('active')) + ' bytes'">{{ formatBytes(sumStorage('active')) }}</span>
          <span class="l">Active storage at the end of the period</span>
          <span class="h">
            deleted {{ formatBytes(sumStorage('deleted')) }} · renditions {{ formatBytes(sumStorage('renditions')) }}
          </span>
        </div>
        <div class="tile card">
          <span class="n" :title="exact(aiTotals.i) + ' input / ' + exact(aiTotals.o) + ' output'">
            {{ formatCount(aiTotals.i) }} / {{ formatCount(aiTotals.o) }}
          </span>
          <span class="l">AI tokens on external models (input / output)</span>
          <span class="h">{{ aiTotals.c }} cancelled call(s)</span>
        </div>
        <div class="tile card" data-test="tile-unattributed">
          <span class="n" :class="{ warn: unattributedCalls > 0 }">{{ unattributedCalls }}</span>
          <span class="l">AI calls not tied to a tenant</span>
          <span class="h">Should be 0: each is a code path that does not set its context</span>
        </div>
      </section>

      <section class="card">
        <div class="tablebar">
          <h2>Tenants</h2>
          <input v-model="query" placeholder="Filter by name" aria-label="Filter by name" />
          <select v-model="stateFilter" aria-label="State">
            <option value="">All states</option>
            <option v-for="st in states" :key="st" :value="st">{{ st }}</option>
          </select>
          <select v-model="sortBy" aria-label="Sort by">
            <option value="active">Sort: active storage</option>
            <option value="users">Sort: peak daily active</option>
            <option value="ai">Sort: AI tokens</option>
            <option value="tenant">Sort: name</option>
          </select>
          <button class="btn secondary" :disabled="exporting" @click="exportCsv">Export CSV</button>
        </div>
        <p v-if="errors.export" class="notice bad">{{ errors.export }}</p>
        <div class="scroll">
          <table data-test="tenant-table">
            <thead>
              <tr>
                <th>Tenant</th><th>State</th>
                <th>Peak daily active</th><th>Distinct active</th><th>Members</th>
                <th>Active</th><th>Deleted</th><th>Renditions</th><th>Active peak</th>
                <th>AI in / out (external)</th><th>Cancelled</th><th>Flags</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="t in shown" :key="t.tenant">
                <td><RouterLink :to="{ path: `/tenants/${t.tenant}`, query: { from: period.from, to: period.to, tz: period.tz } }">{{ t.tenant }}</RouterLink></td>
                <td>{{ t.state }}</td>
                <td>
                  <template v-if="t.users.peak_daily_active">
                    {{ t.users.peak_daily_active.value }}
                    <span v-if="t.users.peak_daily_active.day" class="muted">({{ t.users.peak_daily_active.day }})</span>
                  </template>
                  <span v-else class="muted">—</span>
                </td>
                <td>{{ t.users.distinct_active ?? '—' }}</td>
                <td>{{ t.users.members_now ?? '—' }}</td>
                <td :title="exact(t.storage.active.at_end)">{{ formatBytes(t.storage.active.at_end) }}</td>
                <td :title="exact(t.storage.deleted.at_end)">{{ formatBytes(t.storage.deleted.at_end) }}</td>
                <td :title="exact(t.storage.renditions.at_end)">{{ formatBytes(t.storage.renditions.at_end) }}</td>
                <td :title="exact(t.storage.active.peak?.value)">{{ formatBytes(t.storage.active.peak?.value) }}</td>
                <td>{{ formatCount(external(t.ai.by_model).i) }} / {{ formatCount(external(t.ai.by_model).o) }}</td>
                <td>{{ external(t.ai.by_model).c }}</td>
                <td><span v-for="f in flags(t)" :key="f" class="pill warn">{{ f }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-if="!shown.length" class="empty">No tenants match.</p>
      </section>

      <section class="charts">
        <div class="card wide">
          <h2>Storage by class (end of period)</h2>
          <BaseChart :option="storageOption" height="300px" />
        </div>
        <div class="card wide">
          <h2>AI tokens by model</h2>
          <BaseChart v-if="aiOption.series.length" :option="aiOption" height="300px" />
          <p v-else class="empty">No AI usage recorded in this period.</p>
        </div>
        <div class="card wide">
          <h2>AI spending not billed to tenants</h2>
          <BaseChart v-if="notBilledOption" :option="notBilledOption" />
          <p v-else class="empty">None in this period.</p>
        </div>
      </section>
    </template>

    <UsageHealth :health="health" :error="errors.health" :tz="period.tz" />
  </div>
</template>

<style scoped>
.sub {
  color: var(--muted);
  margin-top: -0.5rem;
}
.tiles {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 1rem;
  margin-bottom: 1rem;
}
.tile {
  display: flex;
  flex-direction: column;
  gap: 0.1rem;
}
.n {
  font-size: 1.6rem;
  font-weight: 600;
  line-height: 1.15;
}
.n.warn {
  color: var(--warning);
}
.l {
  font-size: 0.9rem;
}
.h {
  font-size: 0.75rem;
  color: var(--muted);
}
.tablebar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.6rem;
  margin-bottom: 0.6rem;
}
.tablebar h2 {
  margin: 0 auto 0 0;
}
.scroll {
  overflow-x: auto;
}
.muted {
  color: var(--muted);
  font-size: 0.8rem;
}
.charts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 1rem;
  margin: 1rem 0;
}
.charts .wide {
  grid-column: 1 / -1;
}
td .pill {
  margin-right: 0.25rem;
}
</style>
