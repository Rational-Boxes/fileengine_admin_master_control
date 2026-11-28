// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The period a usage page shows, kept IN THE URL (?from=…&to=…&tz=…) so a view
 * can be sent to another administrator. The zone is remembered per browser, a
 * convenience only: everything still works when storage is unavailable.
 */
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import type { UsagePeriod } from '@/services/api'
import { preset } from '@/services/usageFormat'

const TZ_KEY = 'amc.usage.tz'

export function rememberedZone(): string {
  try {
    return window.localStorage.getItem(TZ_KEY) || 'UTC'
  } catch {
    return 'UTC'
  }
}

export function rememberZone(tz: string): void {
  try {
    window.localStorage.setItem(TZ_KEY, tz)
  } catch {
    /* not remembered; nothing else depends on it */
  }
}

export function usePeriod() {
  const route = useRoute()
  const router = useRouter()

  function fromRoute(): UsagePeriod {
    const q = route.query
    const tz = typeof q.tz === 'string' && q.tz ? q.tz : rememberedZone()
    if (typeof q.from === 'string' && typeof q.to === 'string' && q.from && q.to) {
      return { from: q.from, to: q.to, tz }
    }
    return preset('this_month', tz)
  }

  const period = ref<UsagePeriod>(fromRoute())

  watch(period, (p) => {
    rememberZone(p.tz)
    const q = { ...route.query, from: p.from, to: p.to, tz: p.tz }
    if (q.from !== route.query.from || q.to !== route.query.to || q.tz !== route.query.tz) {
      router.replace({ query: q }).catch(() => undefined)
    }
  }, { immediate: true })

  const key = computed(() => `${period.value.from}|${period.value.to}|${period.value.tz}`)
  return { period, key }
}
