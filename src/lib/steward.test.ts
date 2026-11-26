import { describe, expect, it } from 'vitest'
import { STATUS_META, demoSnapshot, formatUptime } from './steward'

describe('steward client helpers', () => {
  it('formats uptime cleanly across minutes, hours, and days', () => {
    expect(formatUptime(125)).toBe('2m')
    expect(formatUptime(3700)).toBe('1h 1m')
    expect(formatUptime(90060)).toBe('1d 1h 1m')
  })

  it('defines labels for all 6 Steward lifecycle states and a valid demo snapshot', () => {
    expect(Object.keys(STATUS_META)).toHaveLength(6)
    expect(STATUS_META.revoked.tone).toBe('red')
    expect(demoSnapshot.pipeName).toBe('\\\\.\\pipe\\sectl-steward')
    expect(demoSnapshot.apps).toHaveLength(3)
  })
})
