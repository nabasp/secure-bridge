export type SessionState = 'idle' | 'connecting' | 'handshaking' | 'ready' | 'closed'

const ALLOWED: Readonly<Record<SessionState, readonly SessionState[]>> = {
  idle: ['connecting', 'closed'],
  connecting: ['handshaking', 'closed'],
  handshaking: ['ready', 'closed'],
  // ready → connecting covers auto-reconnect; ready → handshaking covers rekey.
  ready: ['closed', 'connecting', 'handshaking'],
  closed: ['connecting'],
}

export type StateListener = (state: SessionState, previous: SessionState) => void

/** Observable connection state machine (idle → connecting → handshaking → ready → closed). */
export class SessionStateMachine {
  private current: SessionState = 'idle'
  private readonly listeners = new Set<StateListener>()

  get state(): SessionState {
    return this.current
  }

  canTransition(to: SessionState): boolean {
    return ALLOWED[this.current].includes(to)
  }

  transition(to: SessionState): void {
    if (!this.canTransition(to)) {
      throw new Error(`Invalid session state transition: ${this.current} → ${to}`)
    }
    const previous = this.current
    this.current = to
    for (const listener of [...this.listeners]) listener(to, previous)
  }

  onChange(listener: StateListener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }
}
