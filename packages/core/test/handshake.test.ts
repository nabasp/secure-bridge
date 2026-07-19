import { describe, expect, it } from 'vitest'
import { NativeHandshake, WebHandshake, decodeHandshake, encodeHandshake } from '../src/index'
import { nodeProvider } from './helpers/node-provider'

async function runHandshake(mode: 1 | 2) {
  const web = new WebHandshake(nodeProvider)
  const native = new NativeHandshake(nodeProvider, { mode })
  const connect = web.begin()
  const handshake = await native.receiveConnect(connect)
  const webFinished = await web.receiveHandshake(handshake)
  const { finishedRaw, readyRaw, result: nativeResult } = await native.receiveFinished(webFinished)
  await web.receiveFinished(finishedRaw)
  const webResult = web.complete(readyRaw)
  return { webResult, nativeResult, connect, handshake }
}

describe('handshake', () => {
  it.each([1, 2] as const)('completes and agrees in mode %d', async (mode) => {
    const { webResult, nativeResult } = await runHandshake(mode)
    expect(webResult.sessionId).toBe(nativeResult.sessionId)
    expect(webResult.version).toBe(1)
    expect(webResult.mode).toBe(mode)
    expect(webResult.keys.macW2N).toEqual(nativeResult.keys.macW2N)
    expect(webResult.keys.noncePrefix).toEqual(nativeResult.keys.noncePrefix)
    if (mode === 2) {
      expect(webResult.keys.encW2N).toBeDefined()
    } else {
      expect(webResult.keys.encW2N).toBeUndefined()
    }
  })

  it('detects a tampered CONNECT (version stripping) via the transcript MAC', async () => {
    const web = new WebHandshake(nodeProvider)
    const native = new NativeHandshake(nodeProvider, { mode: 1 })
    const connect = web.begin()
    // Attacker rewrites supportedVersions in flight
    const tampered = connect.replace('"supportedVersions":[1]', '"supportedVersions":[1,9]')
    const handshake = await native.receiveConnect(tampered)
    const webFinished = await web.receiveHandshake(handshake)
    await expect(native.receiveFinished(webFinished)).rejects.toMatchObject({
      code: 'DOWNGRADE_DETECTED',
    })
  })

  it('detects a tampered HANDSHAKE (mode downgrade) via the transcript MAC', async () => {
    const web = new WebHandshake(nodeProvider)
    const native = new NativeHandshake(nodeProvider, { mode: 2 })
    const connect = web.begin()
    const handshake = await native.receiveConnect(connect)
    const msg = decodeHandshake(handshake)
    const downgraded = encodeHandshake({ ...msg, mode: 1 })
    const webFinished = await web.receiveHandshake(downgraded)
    // Native's transcript differs from web's → mismatch on web's FINISHED
    await expect(native.receiveFinished(webFinished)).rejects.toMatchObject({
      code: 'DOWNGRADE_DETECTED',
    })
  })

  it('web rejects a forged native FINISHED', async () => {
    const web = new WebHandshake(nodeProvider)
    const native = new NativeHandshake(nodeProvider, { mode: 1 })
    const handshake = await native.receiveConnect(web.begin())
    await web.receiveHandshake(handshake)
    const forged = '{"type":"FINISHED","transcriptMac":"' + 'A'.repeat(43) + '="}'
    await expect(web.receiveFinished(forged)).rejects.toMatchObject({
      code: 'DOWNGRADE_DETECTED',
    })
  })

  it('rejects a chosenVersion that was never offered', async () => {
    const web = new WebHandshake(nodeProvider)
    const native = new NativeHandshake(nodeProvider, { mode: 1 })
    const handshake = await native.receiveConnect(web.begin())
    const msg = decodeHandshake(handshake)
    const bumped = encodeHandshake({ ...msg, chosenVersion: 99 })
    await expect(web.receiveHandshake(bumped)).rejects.toMatchObject({
      code: 'UNSUPPORTED_PROTOCOL',
    })
  })

  it('native rejects CONNECT with no common version', async () => {
    const native = new NativeHandshake(nodeProvider, { mode: 1 })
    const raw =
      '{"type":"CONNECT","protocol":"SB1","supportedVersions":[99],"clientRandom":"' +
      'A'.repeat(43) +
      '="}'
    await expect(native.receiveConnect(raw)).rejects.toMatchObject({
      code: 'UNSUPPORTED_PROTOCOL',
    })
  })

  it('rejects malformed and non-canonical handshake messages', async () => {
    const native = new NativeHandshake(nodeProvider, { mode: 1 })
    await expect(native.receiveConnect('{}')).rejects.toMatchObject({ code: 'HANDSHAKE_FAILED' })
    const withSpace =
      '{"type":"CONNECT","protocol":"SB1", "supportedVersions":[1],"clientRandom":"' +
      'A'.repeat(43) +
      '="}'
    await expect(native.receiveConnect(withSpace)).rejects.toMatchObject({
      code: 'HANDSHAKE_FAILED',
    })
  })

  it('passes the resumption token to the native validator', async () => {
    const seen: string[] = []
    const web = new WebHandshake(nodeProvider, { resumptionToken: 'dG9rZW4=' })
    const native = new NativeHandshake(nodeProvider, {
      mode: 1,
      onResumptionToken: (token) => {
        seen.push(token)
        return true
      },
    })
    await native.receiveConnect(web.begin())
    expect(seen).toEqual(['dG9rZW4='])
  })
})
