// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/** Period boundaries in the chosen zone, and display formatting. A wrong month
 *  boundary is a wrong invoice period, so the DST cases are the ones that matter. */
import { describe, expect, it } from 'vitest'
import { exact, formatBytes, formatCount, localMidnight, modelToken, preset } from './usageFormat'

describe('period boundaries', () => {
  it('this month and last month are calendar months in the zone', () => {
    const now = new Date('2026-11-18T12:00:00Z')
    expect(preset('this_month', 'UTC', now)).toEqual(
      { from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z', tz: 'UTC' })
    expect(preset('last_month', 'America/New_York', now)).toEqual(
      { from: '2026-10-01T04:00:00Z', to: '2026-11-01T04:00:00Z', tz: 'America/New_York' })
  })

  it('a month crossing a DST change starts and ends at local midnight', () => {
    // New York leaves daylight time on 2026-11-01: October starts at -04:00,
    // December at -05:00.
    const now = new Date('2026-11-18T12:00:00Z')
    expect(preset('this_month', 'America/New_York', now)).toEqual(
      { from: '2026-11-01T04:00:00Z', to: '2026-12-01T05:00:00Z', tz: 'America/New_York' })
    expect(localMidnight(2026, 3, 29, 'Europe/London').toISOString()).toBe('2026-03-29T00:00:00.000Z')
    expect(localMidnight(2026, 3, 30, 'Europe/London').toISOString()).toBe('2026-03-29T23:00:00.000Z')
  })

  it('the local date decides which month "now" is in', () => {
    // 02:00 UTC on 1 December is still November in Los Angeles.
    const now = new Date('2026-12-01T02:00:00Z')
    expect(preset('this_month', 'America/Los_Angeles', now).from).toBe('2026-11-01T07:00:00Z')
  })

  it('last 30 days is 30 whole days ending at the start of today', () => {
    const p = preset('last_30_days', 'UTC', new Date('2026-11-18T12:00:00Z'))
    expect(p).toEqual({ from: '2026-10-19T00:00:00Z', to: '2026-11-18T00:00:00Z', tz: 'UTC' })
  })
})

describe('formatting', () => {
  it('bytes in binary units, with no measurement shown as a dash', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(1536)).toBe('1.50 KiB')
    expect(formatBytes(5 * 1024 ** 3)).toBe('5.00 GiB')
    expect(formatBytes(null)).toBe('—')
  })

  it('tokens in thousands and millions, exact on hover', () => {
    expect(formatCount(950)).toBe('950')
    expect(formatCount(21_400_000)).toBe('21.4M')
    expect(exact(21_400_000)).toBe('21,400,000')
    expect(exact(null)).toBe('no measurement')
  })

  it('a model keeps one colour wherever it appears', () => {
    expect(modelToken('deepinfra/m1')).toBe(modelToken('deepinfra/m1'))
  })
})
