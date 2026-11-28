<!--
  Copyright (C) 2026 James Hickman
  SPDX-License-Identifier: AGPL-3.0-or-later
-->
<script setup lang="ts">
/**
 * Period and zone. Presets compute calendar boundaries IN THE CHOSEN ZONE, so
 * "Last month" in America/New_York starts at 05:00 UTC. The custom range takes
 * whole local days and sends `to` as the start of the day AFTER the last one, so
 * the window stays half-open the way the API counts.
 */
import { computed, ref, watch } from 'vue'
import type { UsagePeriod } from '@/services/api'
import { localDate, localMidnight, preset, ZONES, type PresetName } from '@/services/usageFormat'

const props = defineProps<{ modelValue: UsagePeriod; final?: boolean | null; busy?: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [UsagePeriod]; refresh: [] }>()

const PRESETS: Array<{ name: PresetName; label: string }> = [
  { name: 'this_month', label: 'This month' },
  { name: 'last_month', label: 'Last month' },
  { name: 'last_30_days', label: 'Last 30 days' },
]

const zones = computed(() =>
  ZONES.includes(props.modelValue.tz) ? ZONES : [props.modelValue.tz, ...ZONES])

const active = computed(() =>
  PRESETS.find((p) => {
    const q = preset(p.name, props.modelValue.tz)
    return q.from === props.modelValue.from && q.to === props.modelValue.to
  })?.name ?? 'custom')

function dayInput(iso: string, endExclusive = false): string {
  const t = new Date(new Date(iso).getTime() - (endExclusive ? 1 : 0))
  const { y, m, d } = localDate(t, props.modelValue.tz)
  return `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`
}

const customFrom = ref(dayInput(props.modelValue.from))
const customTo = ref(dayInput(props.modelValue.to, true))
watch(() => props.modelValue, (p) => {
  customFrom.value = dayInput(p.from)
  customTo.value = dayInput(p.to, true)
})

function choose(name: PresetName) {
  emit('update:modelValue', preset(name, props.modelValue.tz))
}

function applyCustom() {
  const [fy, fm, fd] = customFrom.value.split('-').map(Number)
  const [ty, tm, td] = customTo.value.split('-').map(Number)
  if (!fy || !ty) return
  const tz = props.modelValue.tz
  const from = localMidnight(fy, fm, fd, tz)
  const lastDay = localMidnight(ty, tm, td, tz)
  const next = localDate(new Date(lastDay.getTime() + 36 * 3600_000), tz)
  const to = localMidnight(next.y, next.m, next.d, tz)
  if (to <= from) return
  const iso = (t: Date) => t.toISOString().replace(/\.\d{3}Z$/, 'Z')
  emit('update:modelValue', { from: iso(from), to: iso(to), tz })
}

function changeZone(e: Event) {
  const tz = (e.target as HTMLSelectElement).value
  const name = active.value === 'custom' ? 'this_month' : active.value
  emit('update:modelValue', preset(name, tz))
}
</script>

<template>
  <div class="period card">
    <div class="presets" role="group" aria-label="Period">
      <button v-for="p in PRESETS" :key="p.name" type="button" class="btn secondary sm"
              :class="{ on: active === p.name }" @click="choose(p.name)">
        {{ p.label }}
      </button>
    </div>
    <label class="custom">
      <span>From</span>
      <input v-model="customFrom" type="date" data-test="custom-from" />
      <span>to</span>
      <input v-model="customTo" type="date" data-test="custom-to" />
      <button type="button" class="btn secondary sm" @click="applyCustom">Apply</button>
    </label>
    <label class="zone">
      <span>Time zone</span>
      <select :value="modelValue.tz" data-test="tz" @change="changeZone">
        <option v-for="z in zones" :key="z" :value="z">{{ z }}</option>
      </select>
    </label>
    <span class="right">
      <span v-if="final === true" class="pill ok" data-test="final">Final</span>
      <span v-else-if="final === false" class="pill warn" data-test="final"
            title="Events are still being delivered; figures for this period can still change.">
        Not final — still settling
      </span>
      <button type="button" class="btn secondary sm" :disabled="busy" @click="emit('refresh')">Refresh</button>
    </span>
  </div>
</template>

<style scoped>
.period {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.75rem 1.25rem;
  margin-bottom: 1rem;
}
.presets {
  display: flex;
  gap: 0.35rem;
}
.presets button.on {
  border-color: var(--primary);
  color: var(--primary);
}
.custom,
.zone {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.85rem;
  color: var(--muted);
}
.right {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 0.6rem;
}
</style>
