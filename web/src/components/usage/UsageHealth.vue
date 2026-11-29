<!--
  Copyright (C) 2026 James Hickman
  SPDX-License-Identifier: AGPL-3.0-or-later
-->
<script setup lang="ts">
/**
 * Measurement health (§6.4.4). EMPTY when everything is fine: a panel that always
 * says something trains people to stop reading it. Each line is a fault in the
 * MEASURING, which would otherwise reach an invoice as a quiet wrong number.
 */
import type { UsageHealth } from '@/services/api'
import { showTime } from '@/services/usageFormat'

defineProps<{ health: UsageHealth | null; error?: string; tz: string }>()

function describe(p: Record<string, any>, tz: string): string {
  switch (p.kind) {
    case 'missing_measurements':
      return `${p.tenant}: ${p.present} of ${p.expected} storage measurements in this period`
    case 'stale_measurement':
      return `${p.tenant}: no recent storage measurement` +
        (p.newest ? ` (newest ${showTime(p.newest, tz)})` : ' (none yet)')
    case 'unattributed_ai_calls':
      return `${p.calls} AI call(s) not tied to any tenant — a code path that does not set ` +
        `its context (${Object.entries(p.by_feature ?? {}).map(([f, n]) => `${f}: ${n}`).join(', ')})`
    case 'recorder_missing':
      return `AI usage from ${p.service} cannot be read: ${p.detail}`
    case 'measurement_failures':
      return `${p.count} storage measurement(s) have failed since the console started`
    case 'measurements_unreadable':
      return `storage measurements cannot be read: ${p.detail}`
    default:
      return JSON.stringify(p)
  }
}
</script>

<template>
  <div class="card health" data-test="health">
    <h2>Measurement health</h2>
    <p v-if="error" class="notice bad">{{ error }}</p>
    <template v-else-if="health">
      <p v-if="health.ok" class="empty" data-test="health-ok">Nothing to report.</p>
      <ul v-else>
        <li v-for="(p, i) in health.problems" :key="i" :class="p.kind">{{ describe(p, tz) }}</li>
      </ul>
      <details v-if="health.tenants.some((t) => t.ledger_floor)">
        <summary>Activity history no longer queryable</summary>
        <ul>
          <li v-for="t in health.tenants.filter((x) => x.ledger_floor)" :key="t.tenant">
            {{ t.tenant }}: active users can be counted from {{ showTime(t.ledger_floor!, tz) }}
          </li>
        </ul>
      </details>
    </template>
  </div>
</template>

<style scoped>
ul {
  margin: 0;
  padding-left: 1.1rem;
}
li {
  margin: 0.2rem 0;
  font-size: 0.9rem;
}
li.unattributed_ai_calls,
li.recorder_missing,
li.measurements_unreadable {
  color: var(--warning);
}
</style>
