import { useEffect, useRef, useState, type ReactNode } from 'react'
import { BridgeProvider, useBridge, useBridgeState, useConnection } from '@secure-bridge/react'
import type { BridgeError, SessionState } from '@secure-bridge/web'
import type { MockHostController } from './mock-host'

const STATES: SessionState[] = ['idle', 'connecting', 'handshaking', 'ready', 'closed']

export function App({ mock }: { mock: MockHostController }): ReactNode {
  return (
    <BridgeProvider>
      <div className="app">
        <h1>Secure Bridge Demo</h1>
        {mock.active && (
          <div className="banner">
            🧪 No native host detected — running against an in-page{' '}
            <strong>mock native host</strong> (DEMO ONLY). Load this page from the Android or iOS
            example app for the real thing.
          </div>
        )}
        <ConnectionPanel />
        <EchoScreen />
        <NativeInfoScreen />
        <StressTestScreen />
        <TamperScreen />
      </div>
    </BridgeProvider>
  )
}

function ConnectionPanel() {
  const bridge = useBridge()
  const state = useBridgeState()
  const { error } = useConnection()
  const [handshakeMs, setHandshakeMs] = useState<number | null>(null)
  const startRef = useRef(0)

  useEffect(() => {    
    const offs = [
      bridge.onStateChange((next) => {
        if (next === 'connecting') startRef.current = performance.now()
        if (next === 'ready') setHandshakeMs(performance.now() - startRef.current)
      }),
      bridge.onError((e) => console.error('[SB-ERR]', e.code, '|', e.message.split('\n')[0])),
    ]
    return () => offs.forEach((off) => off())
  }, [bridge])

  const info = state === 'ready' ? bridge.sessionInfo : null
  return (
    <section className="card">
      <h2>Connection</h2>
      <div className="state-track">
        {STATES.map((s) => (
          <span key={s} className={`state-chip${s === state ? ' active' : ''}`}>
            {s}
          </span>
        ))}
      </div>
      <dl className="kv">
        <dt>Session ID</dt>
        <dd>{info?.sessionId ?? '—'}</dd>
        <dt>Protocol version</dt>
        <dd>{info?.version ?? '—'}</dd>
        <dt>Mode</dt>
        <dd>{info === null ? '—' : info.mode === 2 ? '2 — AES-256-GCM' : '1 — HMAC auth'}</dd>
        <dt>Handshake duration</dt>
        <dd>{handshakeMs === null ? '—' : `${handshakeMs.toFixed(1)} ms`}</dd>
        <dt>Last error</dt>
        <dd className={error ? 'bad' : ''}>{error?.code ?? 'none'}</dd>
      </dl>
    </section>
  )
}

function EchoScreen() {
  const bridge = useBridge()
  const { isReady } = useConnection()
  const [input, setInput] = useState('{"event":"echo","text":"hello native"}')
  const [output, setOutput] = useState('')

  const run = async () => {
    try {
      const payload: unknown = JSON.parse(input)
      const response = await bridge.request(payload)
      setOutput(JSON.stringify(response, null, 2))
    } catch (error) {
      setOutput(`✗ ${(error as Error).message.split('\n')[0]}`)
    }
  }

  return (
    <section className="card">
      <h2>Echo (request / response)</h2>
      <textarea rows={3} value={input} onChange={(event) => setInput(event.target.value)} />
      <button disabled={!isReady} onClick={() => void run()}>
        Send request()
      </button>
      {output !== '' && <pre className="output">{output}</pre>}
    </section>
  )
}

function NativeInfoScreen() {
  const bridge = useBridge<{ event: string } | Record<string, unknown>>()
  const { isReady } = useConnection()
  const [info, setInfo] = useState('')

  const run = async () => {
    try {
      const response = await bridge.request({ event: 'getDeviceInfo' })
      setInfo(JSON.stringify(response, null, 2))
    } catch (error) {
      setInfo(`✗ ${(error as Error).message.split('\n')[0]}`)
    }
  }

  return (
    <section className="card">
      <h2>Native info</h2>
      <button disabled={!isReady} onClick={() => void run()}>
        request({'{'}event: 'getDeviceInfo'{'}'})
      </button>
      {info !== '' && <pre className="output">{info}</pre>}
    </section>
  )
}

interface StressResult {
  sent: number
  ok: number
  rateLimited: number
  failed: number
  totalMs: number
  p95Ms: number
  throughput: number
}

function StressTestScreen() {
  const bridge = useBridge()
  const { isReady } = useConnection()
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<StressResult | null>(null)
  const [liveErrors, setLiveErrors] = useState(0)

  useEffect(
    () =>
      bridge.onError((error: BridgeError) => {
        if (error.code === 'RATE_LIMITED') setLiveErrors((count) => count + 1)
      }),
    [bridge],
  )

  const run = async () => {
    setRunning(true)
    setLiveErrors(0)
    setResult(null)
    const COUNT = 1000
    const latencies: number[] = []
    let ok = 0
    let rateLimited = 0
    let failed = 0
    const startAll = performance.now()
    // fire in bursts so the native 500 msg/s limiter visibly kicks in
    const BURST = 100
    for (let offset = 0; offset < COUNT; offset += BURST) {
      const burst = Array.from({ length: Math.min(BURST, COUNT - offset) }, async (_, i) => {
        const start = performance.now()
        try {
          await bridge.request({ event: 'echo', n: offset + i }, { timeoutMs: 3000 })
          latencies.push(performance.now() - start)
          ok += 1
        } catch (error) {
          const code = (error as BridgeError).code
          if (code === 'RATE_LIMITED') rateLimited += 1
          else failed += 1
        }
      })
      await Promise.all(burst)
    }
    const totalMs = performance.now() - startAll
    latencies.sort((a, b) => a - b)
    const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0
    setResult({
      sent: COUNT,
      ok,
      rateLimited,
      failed,
      totalMs,
      p95Ms: p95,
      throughput: (ok / totalMs) * 1000,
    })
    setRunning(false)
  }

  return (
    <section className="card">
      <h2>Stress test</h2>
      <p style={{ fontSize: 13, margin: '0 0 4px' }}>
        Fires 1000 echo requests. The native rate limiter (500 msg/s) will reject the excess — that
        is the DoS guard working, not a bug.
      </p>
      <button disabled={!isReady || running} onClick={() => void run()}>
        {running ? 'Running…' : 'Fire 1000 messages'}
      </button>
      {liveErrors > 0 && (
        <p className="bad" style={{ fontSize: 13 }}>
          ⚡ RATE_LIMITED × {liveErrors} (live)
        </p>
      )}
      {result !== null && (
        <dl className="kv" style={{ marginTop: 10 }}>
          <dt>Delivered</dt>
          <dd className="ok">
            {result.ok} / {result.sent}
          </dd>
          <dt>Rate limited / timed out</dt>
          <dd className={result.rateLimited + result.failed > 0 ? 'bad' : ''}>
            {result.rateLimited + result.failed}
          </dd>
          <dt>Throughput</dt>
          <dd>{result.throughput.toFixed(0)} msg/s</dd>
          <dt>p95 latency</dt>
          <dd>{result.p95Ms.toFixed(1)} ms</dd>
          <dt>Total time</dt>
          <dd>{(result.totalMs / 1000).toFixed(2)} s</dd>
        </dl>
      )}
    </section>
  )
}

function TamperScreen() {
  const bridge = useBridge()
  const { isReady } = useConnection()
  const [log, setLog] = useState<string[]>([])

  useEffect(
    () =>
      bridge.onError((error: BridgeError) => {
        if (error.code === 'INVALID_MAC' || error.code === 'INVALID_SESSION') {
          setLog((entries) => [
            `${new Date().toLocaleTimeString()} — forged envelope rejected: ${error.code}`,
            ...entries.slice(0, 9),
          ])
        }
      }),
    [bridge],
  )

  const run = async () => {
    try {
      // asks the host to write a raw forged envelope onto the channel —
      // simulating an attacker with channel access but no session keys
      await bridge.request({ event: 'tamper' })
    } catch {
      /* the response may race the injected garbage; the log tells the story */
    }
  }

  return (
    <section className="card">
      <h2>Tamper demo</h2>
      <p style={{ fontSize: 13, margin: '0 0 4px' }}>
        Injects a raw fake envelope on the underlying channel. It has no valid MAC, so the SDK
        rejects it before your code ever sees it.
      </p>
      <button disabled={!isReady} onClick={() => void run()}>
        Simulate injected message
      </button>
      {log.length > 0 && (
        <ul className="error-log">
          {log.map((entry, index) => (
            <li key={index}>{entry}</li>
          ))}
        </ul>
      )}
    </section>
  )
}
