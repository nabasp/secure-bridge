import { describe, expect, it } from 'vitest'
import { decodeFrame, encodeFrame, SessionStateMachine } from '../src/index'

describe('frames', () => {
  it('round-trips DATA frames with correlation ids', () => {
    const frame = { t: 'DATA' as const, id: 'abc-123', d: { event: 'getUser' } }
    expect(decodeFrame(encodeFrame(frame))).toEqual(frame)
    const response = { t: 'DATA' as const, re: 'abc-123', d: null }
    expect(decodeFrame(encodeFrame(response))).toEqual(response)
  })

  it('round-trips control frames', () => {
    for (const frame of [
      { t: 'PING' as const },
      { t: 'PONG' as const },
      { t: 'REKEY' as const },
      { t: 'DISCONNECT' as const },
      { t: 'ACK' as const, id: 'x' },
      { t: 'ERROR' as const, code: 'RATE_LIMITED' as const },
    ]) {
      expect(decodeFrame(encodeFrame(frame))).toEqual(frame)
    }
  })

  it('rejects unknown or malformed frames', () => {
    expect(() => decodeFrame('{"t":"EVAL","code":"x"}')).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
    expect(() => decodeFrame('{"t":"DATA"}')).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
    expect(() => decodeFrame('{"t":"ERROR","code":"NOT_A_CODE"}')).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
    expect(() => decodeFrame('nope')).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
  })
})

describe('SessionStateMachine', () => {
  it('follows idle → connecting → handshaking → ready → closed', () => {
    const machine = new SessionStateMachine()
    const seen: string[] = []
    machine.onChange((state) => seen.push(state))
    machine.transition('connecting')
    machine.transition('handshaking')
    machine.transition('ready')
    machine.transition('closed')
    expect(seen).toEqual(['connecting', 'handshaking', 'ready', 'closed'])
  })

  it('rejects invalid transitions', () => {
    const machine = new SessionStateMachine()
    expect(() => machine.transition('ready')).toThrow(/Invalid session state transition/)
  })

  it('supports reconnect (closed → connecting) and rekey (ready → handshaking)', () => {
    const machine = new SessionStateMachine()
    machine.transition('connecting')
    machine.transition('handshaking')
    machine.transition('ready')
    machine.transition('handshaking') // rekey
    machine.transition('ready')
    machine.transition('closed')
    machine.transition('connecting') // reconnect
    expect(machine.state).toBe('connecting')
  })

  it('unsubscribe works', () => {
    const machine = new SessionStateMachine()
    const seen: string[] = []
    const off = machine.onChange((s) => seen.push(s))
    machine.transition('connecting')
    off()
    machine.transition('handshaking')
    expect(seen).toEqual(['connecting'])
  })
})
