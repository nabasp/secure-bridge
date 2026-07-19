/**
 * Raw transport contract. Platform adapters (web MessagePort, Android
 * WebMessagePort, iOS WKScriptMessageHandler, test mocks) implement this;
 * the protocol layers above are transport-independent. Adapters MUST be
 * origin-bound channels — that requirement is normative, not advisory.
 */
export interface RawTransport {
  send(data: string): void
  /** Returns an unsubscribe function. */
  onMessage(listener: (data: string) => void): () => void
  close(): void
}
