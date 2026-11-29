// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The Usage page. What matters: the numbers are the server's (nothing re-derived),
 * the summed tile says it is a sum of peaks, gaps are not zero, unattributed AI
 * calls are loud, the health panel is quiet when all is well, and the period
 * lives in the URL.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import UsageView from './UsageView.vue'
import { usage, type UsageHealth, type UsageOverview } from '@/services/api'
import { SYSTEM_OBSERVER, useSession } from '@/stores/session'

vi.mock('@/components/BaseChart.vue', () => ({ default: { template: '<div class="chart" />' } }))

const models = (calls = 0) => (calls ? [{
  provider: 'deepinfra', model: 'm1', hosting: 'external', calls, input_tokens: 5,
  cached_input_tokens: 0, output_tokens: 1, unmetered_calls: 0, unmetered_input_chars: 0,
  unmetered_output_chars: 0,
  cancelled: { calls: 0, input_tokens: 0, cached_input_tokens: 0, output_tokens: 0,
               unmetered_calls: 0, unmetered_input_chars: 0, unmetered_output_chars: 0 },
  by_feature: {},
}] : [])

function tenant(name: string, peak: number, present = 720) {
  return {
    tenant: name, state: 'live',
    users: { peak_daily_active: { value: peak, day: '2026-11-03' }, distinct_active: peak + 1,
             members_now: 10 },
    storage: {
      unit: 'bytes (logical)',
      active: { at_end: 2 * 1024 ** 3, peak: { value: 2 * 1024 ** 3, at: '' }, average: 1,
                files_at_end: 1, versions_at_end: 1 },
      deleted: { at_end: null, peak: null, average: null, files_at_end: null, versions_at_end: null },
      renditions: { at_end: 0, peak: null, average: 0, files_at_end: 0, versions_at_end: 0 },
      total: { at_end: 2 * 1024 ** 3, peak: null, average: 1 },
      coverage: { expected_measurements: 720, present, level_entering_window: false,
                  window_seconds: 0 },
    },
    ai: { by_model: models(2), coverage: { recorders: ['csai'], missing: {}, first_record: null } },
  }
}

function overview(unattributed = 0, final = true): UsageOverview {
  return {
    window: { from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z', tz: 'UTC' },
    final, method_version: '1', computed_at: '',
    tenants: [tenant('acme', 3), tenant('beta', 4, 700)] as any,
    not_tenants: {
      platform: { by_model: [], coverage: { recorders: [], missing: {} } },
      unattributed: { by_model: models(unattributed) as any, coverage: { recorders: [], missing: {} } },
    },
  }
}

const healthy: UsageHealth = { ok: true, problems: [], tenants: [] }

async function view(o: UsageOverview, h: UsageHealth = healthy, query = '') {
  setActivePinia(createPinia())
  useSession().adopt({ token: 't', subject: 'obs@x', roles: [SYSTEM_OBSERVER], amr: ['pwd', 'totp'] })
  vi.spyOn(usage, 'overview').mockResolvedValue(o)
  vi.spyOn(usage, 'health').mockResolvedValue(h)
  const router = createRouter({ history: createMemoryHistory(),
                                routes: [{ path: '/usage', component: UsageView },
                                         { path: '/tenants/:id', component: { template: '<div/>' } }] })
  await router.push('/usage' + query)
  const w = mount(UsageView, { global: { plugins: [router] } })
  await flushPromises()
  return { w, router }
}

beforeEach(() => { vi.restoreAllMocks() })

describe('the usage page', () => {
  it('labels the summed tile as a sum of peaks, with the server figures', async () => {
    const { w } = await view(overview())
    const tile = w.get('[data-test="tile-users"]').text()
    expect(tile).toContain('7')
    expect(tile).toContain('sum of each tenant')
    expect(w.get('[data-test="tenant-table"]').text()).toContain('2.00 GiB')
  })

  it('shows a missing measurement as a dash and a coverage flag, never as zero', async () => {
    const { w } = await view(overview())
    const table = w.get('[data-test="tenant-table"]').text()
    expect(table).toContain('—')                    // deleted: no measurement
    expect(table).toContain('storage 700/720')
  })

  it('turns the unattributed tile to warning when there are any', async () => {
    const quiet = await view(overview(0))
    expect(quiet.w.get('[data-test="tile-unattributed"] .n').classes()).not.toContain('warn')
    const loud = await view(overview(3))
    const n = loud.w.get('[data-test="tile-unattributed"] .n')
    expect(n.text()).toBe('3')
    expect(n.classes()).toContain('warn')
  })

  it('says when a period is not final', async () => {
    const { w } = await view(overview(0, false))
    expect(w.get('[data-test="final"]').text()).toContain('Not final')
  })

  it('keeps the health panel quiet when everything is fine', async () => {
    const ok = await view(overview())
    expect(ok.w.find('[data-test="health-ok"]').exists()).toBe(true)
    const bad = await view(overview(), { ok: false, tenants: [], problems: [
      { kind: 'recorder_missing', service: 'discussion', detail: 'not configured' }] })
    expect(bad.w.get('[data-test="health"]').text()).toContain('discussion')
  })

  it('puts the period in the URL and reads it back', async () => {
    const q = '?from=2026-10-01T00:00:00Z&to=2026-11-01T00:00:00Z&tz=UTC'
    const { router } = await view(overview(), healthy, q)
    expect(usage.overview).toHaveBeenCalledWith(
      { from: '2026-10-01T00:00:00Z', to: '2026-11-01T00:00:00Z', tz: 'UTC' }, false)
    expect(router.currentRoute.value.query.tz).toBe('UTC')
  })
})

describe('the route', () => {
  it('is guarded by system_observer', async () => {
    const { router } = await import('@/router')
    const r = router.getRoutes().find((x) => x.path === '/usage')
    expect(r?.meta.role).toBe(SYSTEM_OBSERVER)
  })
})
