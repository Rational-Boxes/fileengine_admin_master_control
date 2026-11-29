// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/** One tenant's usage: cancelled calls apart from completed, notices for gaps
 *  and for a period before recording began, and a window before the retained
 *  activity history named as such rather than shown as zero users. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import TenantUsageSection from './TenantUsageSection.vue'
import { usage, type TenantUsage } from '@/services/api'

vi.mock('@/components/BaseChart.vue', () => ({ default: { template: '<div class="chart" />' } }))

const zero = { calls: 0, input_tokens: 0, cached_input_tokens: 0, output_tokens: 0,
               unmetered_calls: 0, unmetered_input_chars: 0, unmetered_output_chars: 0 }
const blk = (v: number | null) => ({ at_end: v, peak: v === null ? null : { value: v, at: '' },
                                     average: v, files_at_end: 1, versions_at_end: 2 })

function data(over: Partial<TenantUsage> = {}): TenantUsage {
  return {
    tenant: 'acme', state: 'live', final: true,
    window: { from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z', tz: 'UTC' },
    users: { peak_daily_active: { value: 2, day: '2026-11-03' }, distinct_active: 3,
             members_now: 9, series: [{ day: '2026-11-01', active: 0 }] },
    storage: { unit: 'b', active: blk(100), deleted: blk(10),
               renditions: { ...blk(5), of_deleted: { at_end: 1 } },
               total: { at_end: 115, peak: null, average: 115 },
               coverage: { expected_measurements: 720, present: 720, level_entering_window: true,
                           window_seconds: 1 },
               series: [] },
    ai: { by_model: [{ provider: 'deepinfra', model: 'm1', hosting: 'external', ...zero,
                       calls: 1, input_tokens: 100,
                       cancelled: { ...zero, calls: 4, unmetered_calls: 3, unmetered_input_chars: 900 },
                       by_feature: { chat: { ...zero, calls: 1, input_tokens: 100, cancelled_calls: 4 } } }],
          coverage: { recorders: ['csai'], missing: {}, first_record: '2026-10-01T00:00:00Z' },
          series: [] },
    ...over,
  }
}

async function section(d: TenantUsage) {
  vi.spyOn(usage, 'tenant').mockResolvedValue(d)
  vi.spyOn(usage, 'hourly').mockResolvedValue([])
  const router = createRouter({ history: createMemoryHistory(),
                                routes: [{ path: '/tenants/:id', component: { template: '<div/>' } }] })
  await router.push('/tenants/acme?from=2026-11-01T00:00:00Z&to=2026-12-01T00:00:00Z&tz=UTC')
  const w = mount(TenantUsageSection, { props: { tenant: 'acme' }, global: { plugins: [router] } })
  await flushPromises()
  return w
}

beforeEach(() => { vi.restoreAllMocks() })

describe('a tenant usage section', () => {
  it('keeps cancelled calls on their own row', async () => {
    const w = await section(data())
    const row = w.get('[data-test="cancelled"]').text()
    expect(row).toContain('Cancelled')
    expect(row).toContain('4')
    expect(row).toContain('3 unmetered')
  })

  it('names a period that starts before AI recording began', async () => {
    const w = await section(data({ ai: { ...data().ai,
      coverage: { recorders: ['csai'], missing: {}, first_record: '2026-11-10T00:00:00Z' } } }))
    expect(w.get('[data-test="first-record"]').text()).toContain('not the same as nothing used')
  })

  it('names missing storage measurements', async () => {
    const d = data()
    d.storage.coverage.present = 600
    const w = await section(d)
    expect(w.get('[data-test="coverage"]').text()).toContain('600 of 720')
  })

  it('shows a window before the retained activity history as such, not as zero users', async () => {
    const w = await section(data({ users: { error: 'window_outside_retained_ledger',
                                            earliest_from: '2026-11-10T00:00:00Z' } }))
    const text = w.get('[data-test="tenant-usage"]').text()
    expect(text).toContain('before the retained activity history')
    expect(text).not.toContain('Peak 0')
  })
})
