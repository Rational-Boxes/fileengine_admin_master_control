// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The PRODUCTION guard (router/index.ts), not a copy.
 *
 * guard.spec.ts builds its own router with a hand-copied guard ("the real route
 * table and guard logic"), so an edit to index.ts that reintroduces a loop would
 * leave it green. Added 2026-12-30 (TESTING_REPORT.md): the same settle-not-first-hop
 * properties, driven through the exported `router`. A fresh module per test, because
 * the guard keeps a module-level `refreshed` flag.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { auth } from '@/services/api'
import { SYSTEM_OBSERVER, SYSTEM_OWNER, SYSTEM_SECURITY } from '@/stores/session'

async function realRouter() {
  vi.resetModules()
  const mod = await import('@/router/index')
  return mod.router
}

beforeEach(() => {
  setActivePinia(createPinia())
  window.sessionStorage.clear()
  window.history.replaceState({}, '', '/')
  // Never reach a live service (see guard.spec.ts for the incident).
  vi.spyOn(auth, 'whoami').mockRejectedValue(new Error('no session'))
})

afterEach(() => vi.restoreAllMocks())

describe('the production guard', () => {
  it('sends a visitor with no session to /login and keeps them there', async () => {
    const router = await realRouter()
    await router.push('/administrators')
    expect(router.currentRoute.value.name).toBe('login')
    expect(router.currentRoute.value.query.next).toBe('/administrators')
    await router.push('/login')
    await router.push('/login')
    expect(router.currentRoute.value.name).toBe('login')
  })

  it('sends a role-less page to /denied, which does not bounce', async () => {
    const router = await realRouter()
    // Imported AFTER resetModules, so the guard and this test share one pinia store module.
    const { useSession: freshSession } = await import('@/stores/session')
    freshSession().adopt({ token: 't', subject: 'obs@x', roles: [SYSTEM_OBSERVER], amr: ['pwd', 'totp'] })
    await router.push('/administrators')
    expect(router.currentRoute.value.name).toBe('denied')
    await router.push('/denied')
    expect(router.currentRoute.value.name).toBe('denied')
    await router.push('/security')
    expect(router.currentRoute.value.name).toBe('denied')
  })

  it('refuses by membership: system_owner does not open an observer route', async () => {
    const router = await realRouter()
    const { useSession: freshSession } = await import('@/stores/session')
    freshSession().adopt({ token: 't', subject: 'o@x', roles: [SYSTEM_OWNER], amr: ['pwd', 'totp'] })
    await router.push('/tenants')
    expect(router.currentRoute.value.name).toBe('denied')
    await router.push('/administrators')
    expect(router.currentRoute.value.name).toBe('administrators')
  })

  it('lets the holder of the role through', async () => {
    const router = await realRouter()
    const { useSession: freshSession } = await import('@/stores/session')
    freshSession().adopt({ token: 't', subject: 's@x', roles: [SYSTEM_SECURITY], amr: ['pwd', 'totp'] })
    await router.push('/queue')
    expect(router.currentRoute.value.name).toBe('queue')
  })

  it('a restored token whose whoami fails lands on /login once', async () => {
    window.sessionStorage.setItem('amc.token', 'expired')
    const router = await realRouter()
    const { auth: freshAuth } = await import('@/services/api')
    vi.spyOn(freshAuth, 'whoami').mockRejectedValue(new Error('expired'))
    await router.push('/administrators')
    expect(router.currentRoute.value.name).toBe('login')
    await router.push('/login')
    expect(router.currentRoute.value.name).toBe('login')
  })
})
