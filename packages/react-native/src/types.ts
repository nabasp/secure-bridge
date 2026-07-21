/**
 * Public types for @secure-bridge/react-native.
 *
 * These mirror the native host configuration on Android
 * (`dev.securebridge.BridgeConfig`) and iOS (`SecureBridge.BridgeConfig`).
 * Security lives on the native side; nothing here can weaken it — anything that
 * does is a `dangerously*` flag, exactly as on the native SDKs.
 */

/** Protocol mode. Crypto parameters are fixed by the spec — no other knobs exist. */
export type SecureBridgeMode = 'auth' | 'encrypted'

/** Security configuration passed to the native host at attach time. */
export interface SecureBridgeConfig {
  /** Exact origins allowed to use the bridge, e.g. `https://app.company.com`. */
  allowedOrigins: string[]
  /** `auth` = HMAC only (default); `encrypted` = HMAC + AES-256-GCM. */
  mode?: SecureBridgeMode
  /** Verbose lifecycle logging + the `http://localhost` dev exception. */
  debug?: boolean
  /** Max payload size in bytes, enforced before any crypto work. */
  maxMessageBytes?: number
  /** Inbound messages per second per session. */
  rateLimitPerSecond?: number
  /** Timestamp acceptance window in ms. */
  timestampWindowMs?: number
  /** Consecutive validation failures before the session is terminated. */
  maxConsecutiveFailures?: number
  /** Handshake attempts allowed per minute. */
  handshakeAttemptsPerMinute?: number
  /** DANGER: allow `file://` content (fully bundled apps only). */
  dangerouslyAllowFileOrigin?: boolean
  /** DANGER: disable the inbound rate limiter. */
  dangerouslyDisableRateLimit?: boolean
  /** DANGER: keep debug logging in release builds. */
  dangerouslyEnableDebugInRelease?: boolean
}

/** A rejected message / protocol error surfaced from the native host. */
export interface SecureBridgeError {
  /** Stable machine code, e.g. `INVALID_MAC`, `CONFIG_INVALID`. */
  code: string
  /** Human-readable detail (may be empty). */
  message: string
}

/** Handler for `respondTo`; may return synchronously or a Promise. */
export type ResponderHandler = (payload: unknown) => unknown | Promise<unknown>

/**
 * The attached bridge. Listener registrations return an unsubscribe function,
 * mirroring the native `Bridge` API on Android and iOS.
 */
export interface SecureBridgeInstance {
  /** Opaque id correlating this bridge with its native counterpart. */
  readonly bridgeId: string
  /** Send an application payload (any JSON-serializable value). */
  send(payload: unknown): void
  /**
   * Request/response sugar: handle web `request({ event: name, ... })` calls.
   * Convention only — payloads remain opaque to the protocol.
   */
  respondTo(event: string, handler: ResponderHandler): () => void
  /** Application messages from the web side. */
  onMessage(listener: (data: unknown) => void): () => void
  /** Every rejected message / protocol error. */
  onError(listener: (error: SecureBridgeError) => void): () => void
  /** Session lifecycle: true when READY, false when the session ends. */
  onReadyChanged(listener: (ready: boolean) => void): () => void
  /** Tear down: close the session, zeroize keys, stop processing. */
  detach(): void
}

/** Result of {@link useSecureBridge}. */
export interface UseSecureBridgeResult {
  /** The bridge once attached, else `null`. */
  bridge: SecureBridgeInstance | null
  /** True once the native channel is attached (attach before load). */
  attached: boolean
  /** True while a session is READY. */
  ready: boolean
  /** The most recent error, cleared when a session becomes ready. */
  error: SecureBridgeError | null
}
