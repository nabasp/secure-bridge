import { bridgeError } from '../errors/index'

/**
 * Payload serializer contract. Applies to the payload only — the envelope
 * has a fixed canonical encoding. JSON is built in; MessagePack/CBOR are
 * explicitly out of scope for v1 (clean extension point, no speculative code).
 */
export interface PayloadSerializer {
  /** Serialize an application payload to JSON text (the opaque wire payload). */
  serialize(data: unknown): string
  /** Parse received payload text back to an application value. */
  deserialize(text: string): unknown
}

export const jsonSerializer: PayloadSerializer = {
  serialize(data: unknown): string {
    let text: string | undefined
    try {
      text = JSON.stringify(data)
    } catch {
      throw bridgeError('SERIALIZATION_FAILED', 'Payload could not be serialized to JSON.')
    }
    if (text === undefined) {
      throw bridgeError('SERIALIZATION_FAILED', 'Payload is not JSON-serializable.')
    }
    return text
  },
  deserialize(text: string): unknown {
    try {
      return JSON.parse(text)
    } catch {
      throw bridgeError('SERIALIZATION_FAILED', 'Payload is not valid JSON.')
    }
  },
}
