// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Formatting and period arithmetic for the usage dashboard. DISPLAY ONLY: no
 * figure is computed here. Exact values stay in tooltips and in the CSV.
 */

import type { UsagePeriod } from './api'

const BIN = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']

/** Binary units (GiB, TiB): what storage is billed and provisioned in. */
export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—'
  if (n < 1024) return `${n} B`
  let v = n
  let i = 0
  while (v >= 1024 && i < BIN.length - 1) {
    v /= 1024
    i += 1
  }
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${BIN[i]}`
}

/** Thousands and millions, for tokens. */
export function formatCount(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—'
  if (Math.abs(n) < 1000) return String(n)
  if (Math.abs(n) < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`
  if (Math.abs(n) < 1_000_000_000) return `${(n / 1_000_000).toFixed(n < 10_000_000 ? 2 : 1)}M`
  return `${(n / 1_000_000_000).toFixed(2)}B`
}

/** The exact figure, grouped, for a tooltip. */
export function exact(n: number | null | undefined): string {
  return n === null || n === undefined ? 'no measurement' : n.toLocaleString('en-US')
}

// ── zones ──────────────────────────────────────────────────────────────────

/** Milliseconds that `tz` is ahead of UTC at instant `ms`. */
export function tzOffsetMs(ms: number, tz: string): number {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
  const parts: Record<string, number> = {}
  for (const p of f.formatToParts(new Date(ms))) {
    if (p.type !== 'literal') parts[p.type] = Number(p.value)
  }
  const asUtc = Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute,
                         parts.second)
  return asUtc - Math.floor(ms / 1000) * 1000
}

/** The UTC instant of local midnight on y-m-d in `tz` — correct across DST. */
export function localMidnight(y: number, m: number, d: number, tz: string): Date {
  const guess = Date.UTC(y, m - 1, d)
  let t = guess - tzOffsetMs(guess, tz)
  t = guess - tzOffsetMs(t, tz)          // the offset AT midnight, not at UTC midnight
  return new Date(t)
}

/** The calendar date in `tz` at instant `at`. */
export function localDate(at: Date, tz: string): { y: number; m: number; d: number } {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit',
                                              day: '2-digit' })
  const [y, m, d] = f.format(at).split('-').map(Number)
  return { y, m, d }
}

export type PresetName = 'this_month' | 'last_month' | 'last_30_days'

/** Half-open periods, `[from, to)`, as the API takes them, in the chosen zone. */
export function preset(name: PresetName, tz: string, now: Date = new Date()): UsagePeriod {
  const { y, m, d } = localDate(now, tz)
  const iso = (t: Date) => t.toISOString().replace(/\.\d{3}Z$/, 'Z')
  if (name === 'this_month') {
    const nextY = m === 12 ? y + 1 : y
    const nextM = m === 12 ? 1 : m + 1
    return { from: iso(localMidnight(y, m, 1, tz)), to: iso(localMidnight(nextY, nextM, 1, tz)), tz }
  }
  if (name === 'last_month') {
    const prevY = m === 1 ? y - 1 : y
    const prevM = m === 1 ? 12 : m - 1
    return { from: iso(localMidnight(prevY, prevM, 1, tz)), to: iso(localMidnight(y, m, 1, tz)), tz }
  }
  // The last 30 whole days, ending at the start of today.
  const today = localMidnight(y, m, d, tz)
  const start = new Date(today.getTime() - 30 * 86400_000)
  const s = localDate(new Date(start.getTime() + 12 * 3600_000), tz)
  return { from: iso(localMidnight(s.y, s.m, s.d, tz)), to: iso(today), tz }
}

/** A date or time shown in the selected zone. */
export function showDay(iso: string, tz: string): string {
  return new Intl.DateTimeFormat('en-GB', { timeZone: tz, day: 'numeric', month: 'short',
                                            year: 'numeric' }).format(new Date(iso))
}

export function showTime(iso: string, tz: string): string {
  return new Intl.DateTimeFormat('en-GB', { timeZone: tz, day: 'numeric', month: 'short',
                                            hour: '2-digit', minute: '2-digit' })
    .format(new Date(iso))
}

// ── colours ────────────────────────────────────────────────────────────────

/** Storage classes keep ONE colour everywhere they appear. */
export const STORAGE_TOKEN: Record<string, string> = {
  active: '--primary',
  deleted: '--warning',
  renditions: '--muted',
}

const MODEL_TOKENS = ['--primary', '--success', '--warning', '--danger', '--muted']

/** A model keeps one colour on every chart and page: chosen from its name, not
 *  from its position in whichever list a chart happens to draw. */
export function modelToken(model: string): string {
  let h = 0
  for (const ch of model) h = (h * 31 + ch.charCodeAt(0)) >>> 0
  return MODEL_TOKENS[h % MODEL_TOKENS.length]
}

export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
}

export const ZONES = ['UTC', 'America/New_York', 'America/Chicago', 'America/Denver',
                      'America/Los_Angeles', 'Europe/London', 'Europe/Paris', 'Asia/Tokyo',
                      'Australia/Sydney']
