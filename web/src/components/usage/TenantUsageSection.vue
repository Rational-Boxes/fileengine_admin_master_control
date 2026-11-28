<!--
  Copyright (C) 2026 James Hickman
  SPDX-License-Identifier: AGPL-3.0-or-later
-->
<script setup lang="ts">
/**
 * One tenant's usage (§6.4.3), on its detail page. Same figures as the billing
 * API's /tenants/{t}/usage with series; gaps drawn as breaks (null), never zero.
 */
import { computed, ref, watch } from 'vue'
import BaseChart from '@/components/BaseChart.vue'
import PeriodPicker from './PeriodPicker.vue'
import { usePeriod } from './usePeriod'
import { apiError } from '@/services/client'
import { usage, type TenantUsage } from '@/services/api'
import { cssVar, exact, formatBytes, formatCount, modelToken, showDay, showTime,
         STORAGE_TOKEN } from '@/services/usageFormat'

const props = defineProps<{ tenant: string }>()
const { period, key } = usePeriod()
const data = ref<TenantUsage | null>(null)
const hourly = ref<Array<{ at: string; active: number; deleted: number; renditions: number }> | null>(null)
const error = ref('')
const loading = ref(false)

const HOURLY_MAX_MS = 14 * 86400_000
const short = computed(() =>
  new Date(period.value.to).getTime() - new Date(period.value.from).getTime() <= HOURLY_MAX_MS)

async function load(refresh = false) {
  loading.value = true
  error.value = ''
  try {
    data.value = await usage.tenant(props.tenant, period.value, refresh)
    hourly.value = short.value ? await usage.hourly(props.tenant, period.value) : null
  } catch (e) {
    data.value = null
    error.value = apiError(e)
  }
  loading.value = false
}
watch([key, () => props.tenant], () => load(), { immediate: true })

const usersError = computed(() => data.value?.users.error ?? '')

const usersOption = computed(() => {
  const s = data.value?.users.series ?? []
  const peak = data.value?.users.peak_daily_active
  const members = data.value?.users.members_now
  return {
    tooltip: { trigger: 'axis' },
    xAxis: { type: 'category', data: s.map((d) => d.day) },
    yAxis: { type: 'value', minInterval: 1 },
    series: [{
      name: 'active users', type: 'bar', barMaxWidth: 22,
      itemStyle: { color: cssVar('--primary') },
      data: s.map((d) => d.active),
      markPoint: peak?.day ? {
        symbolSize: 34,
        data: [{ name: 'peak', coord: [peak.day, peak.value], value: peak.value }],
      } : undefined,
      markLine: members !== null && members !== undefined ? {
        symbol: 'none', label: { formatter: `members now: ${members}` },
        lineStyle: { color: cssVar('--muted'), type: 'dashed' },
        data: [{ yAxis: members }],
      } : undefined,
    }],
  }
})

const storageOption = computed(() => {
  const classes = ['active', 'deleted', 'renditions'] as const
  let xs: string[] = []
  let get: (cls: (typeof classes)[number], i: number) => number | null
  if (hourly.value) {
    xs = hourly.value.map((h) => showTime(h.at, period.value.tz))
    get = (cls, i) => hourly.value![i][cls]
  } else {
    const s = data.value?.storage.series ?? []
    xs = s.map((d) => d.day)
    get = (cls, i) => s[i][cls]
  }
  return {
    legend: {},
    tooltip: { trigger: 'axis', valueFormatter: (v: number | null) => `${formatBytes(v)} (${exact(v)})` },
    xAxis: { type: 'category', data: xs, boundaryGap: false },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => formatBytes(v) } },
    series: classes.map((cls) => ({
      name: cls, type: 'line', stack: 'storage', showSymbol: false,
      // connectNulls OFF: a missing measurement is a break in the line.
      connectNulls: false,
      areaStyle: { opacity: 0.35 },
      itemStyle: { color: cssVar(STORAGE_TOKEN[cls]) },
      lineStyle: { color: cssVar(STORAGE_TOKEN[cls]) },
      data: xs.map((_x, i) => get(cls, i)),
    })),
  }
})

const aiDailyOption = computed(() => {
  const s = data.value?.ai.series ?? []
  const days = (data.value?.users.series ?? []).map((d) => d.day)
  const models = [...new Set(s.map((r) => `${r.provider}/${r.model}`))].sort()
  return {
    legend: { type: 'scroll' },
    tooltip: { trigger: 'axis', valueFormatter: (v: number) => `${formatCount(v)} (${exact(v)})` },
    xAxis: { type: 'category', data: days.length ? days : [...new Set(s.map((r) => r.day))].sort() },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => formatCount(v) } },
    series: models.map((m) => ({
      name: m, type: 'bar', stack: 'tokens',
      itemStyle: { color: cssVar(modelToken(m)) },
      data: (days.length ? days : []).map((d) => {
        const r = s.find((x) => x.day === d && `${x.provider}/${x.model}` === m)
        return r ? r.input_tokens + r.output_tokens : 0
      }),
    })),
  }
})

const exporting = ref(false)
async function exportCsv() {
  exporting.value = true
  try { await usage.exportTenant(props.tenant, period.value) } catch (e) { error.value = apiError(e) }
  exporting.value = false
}
</script>

<template>
  <section class="usage" data-test="tenant-usage">
    <div class="head">
      <h2>Usage</h2>
      <button class="btn secondary" :disabled="exporting || !data" @click="exportCsv">Export CSV</button>
    </div>
    <PeriodPicker v-model="period" :final="data ? data.final ?? null : null" :busy="loading"
                  @refresh="load(true)" />
    <p v-if="error" class="notice bad">{{ error }}</p>
    <p v-else-if="loading && !data" class="empty">Loading…</p>

    <template v-if="data">
      <div v-if="data.storage.coverage.present < data.storage.coverage.expected_measurements"
           class="notice warn" data-test="coverage">
        {{ data.storage.coverage.present }} of {{ data.storage.coverage.expected_measurements }}
        storage measurements exist for this period. Missing ones show as breaks, not as zero.
      </div>
      <div v-if="data.ai.coverage.first_record && data.window && data.ai.coverage.first_record > data.window.from"
           class="notice warn" data-test="first-record">
        AI usage was recorded from {{ showDay(data.ai.coverage.first_record, period.tz) }}.
        Nothing earlier was recorded, which is not the same as nothing used.
      </div>
      <div v-if="Object.keys(data.ai.coverage.missing).length" class="notice warn">
        AI usage cannot be read from: {{ Object.entries(data.ai.coverage.missing).map(([s, w]) => `${s} (${w})`).join(', ') }}
      </div>

      <div class="grid">
        <div class="card wide">
          <h3>Active users per day</h3>
          <p v-if="usersError" class="notice warn">
            This period starts before the retained activity history; active users can be counted
            from {{ data.users.earliest_from ? showDay(data.users.earliest_from, period.tz) : 'a later date' }}.
          </p>
          <template v-else>
            <p class="figure">
              Peak <strong>{{ data.users.peak_daily_active?.value }}</strong>
              <span v-if="data.users.peak_daily_active?.day"> on {{ data.users.peak_daily_active.day }}</span>
              · distinct {{ data.users.distinct_active }}
              · members now {{ data.users.members_now ?? '—' }}
            </p>
            <BaseChart :option="usersOption" />
          </template>
        </div>

        <div class="card wide">
          <h3>Storage over time {{ hourly ? '(hourly)' : '(daily peak)' }}</h3>
          <table class="classes">
            <thead><tr><th></th><th>At end</th><th>Peak</th><th>Average</th><th>Files</th><th>Versions</th></tr></thead>
            <tbody>
              <tr v-for="cls in (['active', 'deleted', 'renditions'] as const)" :key="cls">
                <th>{{ cls }}</th>
                <td :title="exact(data.storage[cls].at_end)">{{ formatBytes(data.storage[cls].at_end) }}</td>
                <td :title="exact(data.storage[cls].peak?.value)">{{ formatBytes(data.storage[cls].peak?.value) }}</td>
                <td :title="exact(data.storage[cls].average)">{{ formatBytes(data.storage[cls].average) }}</td>
                <td>{{ data.storage[cls].files_at_end ?? '—' }}</td>
                <td>{{ data.storage[cls].versions_at_end ?? '—' }}</td>
              </tr>
              <tr class="sub">
                <th>of which renditions in the bin</th>
                <td :title="exact(data.storage.renditions.of_deleted?.at_end)">{{ formatBytes(data.storage.renditions.of_deleted?.at_end) }}</td>
                <td colspan="4"></td>
              </tr>
            </tbody>
          </table>
          <BaseChart :option="storageOption" height="280px" />
        </div>

        <div class="card wide">
          <h3>AI tokens per day</h3>
          <BaseChart v-if="data.ai.by_model.length" :option="aiDailyOption" />
          <p v-else class="empty">No AI usage recorded in this period.</p>
        </div>

        <div v-for="m in data.ai.by_model" :key="m.provider + m.model" class="card wide" data-test="model">
          <h3>
            {{ m.provider }} / {{ m.model }}
            <span v-if="m.hosting === 'self'" class="pill">self-hosted</span>
          </h3>
          <div class="scroll">
            <table>
              <thead><tr><th>Feature</th><th>Calls</th><th>Input</th><th>Cached input</th><th>Output</th><th>Cancelled calls</th></tr></thead>
              <tbody>
                <tr v-for="(f, name) in m.by_feature" :key="name">
                  <td>{{ name }}</td><td>{{ f.calls }}</td>
                  <td :title="exact(f.input_tokens)">{{ formatCount(f.input_tokens) }}</td>
                  <td :title="exact(f.cached_input_tokens)">{{ formatCount(f.cached_input_tokens) }}</td>
                  <td :title="exact(f.output_tokens)">{{ formatCount(f.output_tokens) }}</td>
                  <td>{{ f.cancelled_calls }}</td>
                </tr>
                <tr class="total">
                  <td>Completed</td><td>{{ m.calls }}</td>
                  <td :title="exact(m.input_tokens)">{{ formatCount(m.input_tokens) }}</td>
                  <td :title="exact(m.cached_input_tokens)">{{ formatCount(m.cached_input_tokens) }}</td>
                  <td :title="exact(m.output_tokens)">{{ formatCount(m.output_tokens) }}</td>
                  <td></td>
                </tr>
                <tr class="cancelled" data-test="cancelled">
                  <td>Cancelled</td><td>{{ m.cancelled.calls }}</td>
                  <td :title="exact(m.cancelled.input_tokens)">{{ formatCount(m.cancelled.input_tokens) }}</td>
                  <td :title="exact(m.cancelled.cached_input_tokens)">{{ formatCount(m.cancelled.cached_input_tokens) }}</td>
                  <td :title="exact(m.cancelled.output_tokens)">{{ formatCount(m.cancelled.output_tokens) }}</td>
                  <td>
                    {{ m.cancelled.unmetered_calls }} unmetered
                    ({{ formatCount(m.cancelled.unmetered_input_chars) }} chars in,
                    {{ formatCount(m.cancelled.unmetered_output_chars) }} out)
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-if="m.unmetered_calls" class="muted">
            {{ m.unmetered_calls }} completed call(s) reported no token counts
            ({{ formatCount(m.unmetered_input_chars) }} chars in, {{ formatCount(m.unmetered_output_chars) }} out).
          </p>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.usage {
  margin-top: 1.5rem;
}
.head {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 1rem;
}
.wide {
  grid-column: 1 / -1;
}
.figure {
  margin: 0 0 0.5rem;
  color: var(--muted);
}
.figure strong {
  color: var(--fg);
}
.scroll {
  overflow-x: auto;
}
table.classes th {
  text-transform: none;
}
tr.sub th,
tr.sub td {
  color: var(--muted);
  font-weight: normal;
  font-size: 0.85rem;
}
tr.total td {
  font-weight: 600;
}
tr.cancelled td {
  color: var(--muted);
}
.muted {
  color: var(--muted);
  font-size: 0.85rem;
}
h3 .pill {
  margin-left: 0.4rem;
}
</style>
