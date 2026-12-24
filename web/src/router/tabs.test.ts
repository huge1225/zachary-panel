import { describe, expect, it } from 'vitest'
import { PANEL_TABS, tabFromPath } from './tabs'

describe('tabFromPath', () => {
  it('maps every known tab path', () => {
    for (const tab of PANEL_TABS) {
      expect(tabFromPath(`/${tab}`)).toBe(tab)
    }
  })

  it('falls back to dashboard for root and unknown paths', () => {
    expect(tabFromPath('/')).toBe('dashboard')
    expect(tabFromPath('')).toBe('dashboard')
    expect(tabFromPath('/does-not-exist')).toBe('dashboard')
  })

  it('ignores nested segments, query strings and hashes', () => {
    expect(tabFromPath('/rules/123')).toBe('rules')
    expect(tabFromPath('/store?plan=1')).toBe('store')
    expect(tabFromPath('/tickets#list')).toBe('tickets')
    expect(tabFromPath('//nodes')).toBe('nodes')
  })
})
