# Secure Bridge Protocol — SB1

**Status: v1.0, normative.** This document specifies the wire format,
handshake, key schedule, and validation rules implemented by
`@secure-bridge/core` (reference), the Android SDK, and the iOS SDK. The
JSON files under [`test-vectors/`](test-vectors) are part of the spec: a
conforming implementation MUST reproduce them byte-exactly.

The key words MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.

## 1. Model and roles

Two peers, **web** (inside a WebView) and **native** (the host app), exchange
UTF-8 text messages over an origin-bound platform channel. The protocol
provides per-message authentication (HMAC-SHA256), replay protection, and —
in Mode 2 — payload confidentiality (AES-256-GCM). Payloads are opaque: the
protocol never interprets application data.

Directions are named `w2n` (web → native) and `n2w` (native → web). All
cryptographic material is directional; a message MAC'd for one direction is
invalid in the other (reflection resistance).

- **Mode 1 (AUTH):** HMAC authentication only. Default.
- **Mode 2 (ENCRYPTED):** HMAC plus AES-256-GCM payload encryption.

## 2. Canonical envelope

Every post-handshake message is one JSON object with keys in **exactly** this
order, UTF-8, no whitespace:

```
{"protocol":"SB1","version":1,"sessionId":"<id>","messageId":"<id>","seq":N,"timestamp":T,"nonce":"<b64>","mac":"<b64>","payload":<opaque>}
```

| Field       | Type     | Constraints                                             |
| ----------- | -------- | ------------------------------------------------------- |
| `protocol`  | string   | literal `"SB1"`                                         |
| `version`   | integer  | negotiated protocol version (1)                         |
| `sessionId` | string   | `[A-Za-z0-9-]{1,64}` (UUID recommended)                 |
| `messageId` | string   | `[A-Za-z0-9-]{1,64}`, unique per message                |
| `seq`       | integer  | per-direction counter, starts at 1, strictly increasing |
| `timestamp` | integer  | Unix **milliseconds** at send time                      |
| `nonce`     | string   | base64 of 12 bytes (§6 for Mode 2 construction)         |
| `mac`       | string   | base64 of 32 bytes (HMAC-SHA256)                        |
| `payload`   | any JSON | opaque; in Mode 2: `{"ct":"<b64>","tag":"<b64>"}`       |

Integers MUST be serialized as plain decimal (no exponent, no fraction, no
leading zeros). Header strings are constrained to charsets that cannot
contain JSON metacharacters, which makes the canonical encoding injective.

**Canonical enforcement on receive:** the receiver parses the JSON, rebuilds
the header prefix from the parsed fields, and byte-compares it against the
received text. Any deviation (key order, whitespace, number formatting,
escapes, duplicate keys) MUST be rejected with `SERIALIZATION_FAILED`. The
payload bytes between `"payload":` and the final `}` are extracted verbatim
and MUST NOT be re-serialized.

### 2.1 MAC

`mac = HMAC-SHA256(k_mac_dir, utf8(envelope with mac set to "" ))`

The MAC input is the exact canonical text with the `mac` value empty. Verify
with a constant-time comparison. MAC failures MUST NOT reveal anything
beyond the code `INVALID_MAC`.

## 3. Handshake

Pre-session control messages, also canonically encoded (fixed key order, no
whitespace; receivers byte-check by re-encoding):

```
web → native   {"type":"CONNECT","protocol":"SB1","supportedVersions":[1],"clientRandom":"<b64 32B>"[,"resumptionToken":"<b64>"]}
native → web   {"type":"HANDSHAKE","chosenVersion":1,"mode":1|2,"serverRandom":"<b64 32B>","sessionId":"<id>","keyMaterial":"<b64 32B>"}
web → native   {"type":"FINISHED","transcriptMac":"<b64 32B>"}
native → web   {"type":"FINISHED","transcriptMac":"<b64 32B>"}
native → web   {"type":"READY"[,"resumptionToken":"<b64>"]}
```

- Native MUST choose the highest mutually supported version; if none:
  `UNSUPPORTED_PROTOCOL`. Web MUST verify `chosenVersion` was offered.
- **Transcript:** `utf8(CONNECT) || utf8(HANDSHAKE)` — the raw bytes as
  sent/received, including the full `supportedVersions` list.
- Web's FINISHED MAC is keyed with `k_mac_w2n`; native's with `k_mac_n2w`.
- Any FINISHED mismatch MUST abort with `DOWNGRADE_DETECTED`: an attacker
  who alters versions or mode in flight desynchronizes the two transcripts.
- Handshake attempts SHOULD be rate limited (default 5/minute).

**Trust statement.** `keyMaterial` travels in cleartext over the platform
channel; its confidentiality at bootstrap rests entirely on the channel's
origin binding (androidx `addWebMessageListener` origin rules; the WKWebView
isolated-world port handoff). The same applies to the resumption token.

### 3.1 Resumption

Native MAY issue a single-use resumption token in READY (TTL ≈ 30 s,
recommended ≤ 8 outstanding). Presenting it in a later CONNECT restores
logical continuity only; the handshake and all keys are always fresh. An
invalid or expired token MUST NOT fail the handshake.

## 4. Key schedule (HKDF-SHA256, RFC 5869)

```
master        = HKDF-Extract(salt = clientRandom || serverRandom, ikm = keyMaterial)
k_mac_w2n     = HKDF-Expand(master, "sb1 mac web->native", 32)
k_mac_n2w     = HKDF-Expand(master, "sb1 mac native->web", 32)
k_enc_w2n     = HKDF-Expand(master, "sb1 enc web->native", 32)   # Mode 2 only
k_enc_n2w     = HKDF-Expand(master, "sb1 enc native->web", 32)   # Mode 2 only
nonce_prefix  = HKDF-Expand(master, "sb1 nonce prefix", 4)
```

Info strings are ASCII. `nonce_prefix` is shared by both directions and is
not secret (it appears in every Mode 2 nonce on the wire). Implementations
MUST NOT expose key material through any public API and SHOULD zeroize key
buffers on session end where the platform permits.

## 5. Session and validation

Session states: `idle → connecting → handshaking → ready → closed`
(`ready → handshaking` for rekey, `closed → connecting` for reconnect).

Validation order on receive — cheapest first, all normative:

1. Session exists and is READY, else `INVALID_SESSION`.
2. Size: payload ≤ limit (default 1 MB) **before any crypto work**, else
   `PAYLOAD_TOO_LARGE`. A cheap whole-message length guard SHOULD run before
   parsing.
3. Rate limit (default 500 msg/s token bucket): `RATE_LIMITED`. Rate-limit
   rejections MUST NOT count toward the failure threshold.
4. Timestamp within window: `|now − timestamp| ≤ 60 000 ms` (default), else
   `INVALID_TIMESTAMP`.
5. Replay: `seq` strictly greater than the highest accepted `seq` (gaps
   allowed), else `INVALID_SEQUENCE`; `nonce` unseen within the window, else
   `INVALID_NONCE`. The seen-nonce cache is a sliding window: entries older
   than the window MUST be evicted (bounded memory).
6. HMAC (constant-time), else `INVALID_MAC`. Replay-window state MUST be
   committed only after the MAC verifies (see §7.1).
7. Mode 2: decrypt, else `DECRYPTION_FAILED`.

Consecutive validation failures beyond a threshold (default 10) MUST
terminate the session with `SESSION_TERMINATED` and destroy its keys. A
successful message resets the counter.

Message processing MUST be serialized per session: the replay check is
side-effect-free until commit, so concurrent validation of two copies of the
same message could otherwise accept both (§7.1).

## 6. Mode 2 — AES-256-GCM

- Nonce (96 bits) = `nonce_prefix (4B) || seq as big-endian uint64 (8B)`.
  Counter-based construction makes nonce reuse under a key structurally
  impossible; random-only nonces are forbidden. Same-nonce use across the
  two directions is safe because the directional keys differ.
- AAD = the canonical header object without `mac`/`payload`:
  `{"protocol":"SB1","version":V,"sessionId":"…","messageId":"…","seq":N,"timestamp":T,"nonce":"…"}` (UTF-8).
- Wire payload: `{"ct":"<b64>","tag":"<b64>"}` with a 16-byte tag. The
  envelope HMAC still covers the full message (uniform validation).
- Hard cap 2^32 messages per direction per session; reaching it MUST force
  an automatic rekey (fresh handshake, invisible to the application).
- No cipher, key-size, or nonce parameters may be configurable anywhere.

## 7. Security considerations

### 7.1 Replay-commit ordering

`check → MAC verify → commit` lets an attacker-supplied (forged) message
probe the replay window without polluting it. The cost is a TOCTOU hazard:
implementations MUST serialize `open()` per session so two copies of one
valid message cannot both pass `check` before either commits. The reference
implementation regression-tests this.

### 7.2 Base64

Decoders MUST be strict: canonical alphabet, mandatory padding, non-zero
trailing bits rejected. Lenient decoders create MAC-input malleability.

### 7.3 Out of scope

Same-realm XSS in the hosted page, a compromised native host or OS, and
reverse engineering of the app are out of scope (see the threat model in
the project README/TDD). The web SDK runs with the page's authority.

## 8. Reserved internal frame types

`CONNECT HANDSHAKE FINISHED READY PING PONG ACK ERROR DATA REKEY DISCONNECT`
are never exposed to applications. Post-handshake frames travel inside
envelope payloads as `{"t":"DATA","d":<opaque>}` (with optional `id`/`re`
correlation for request/response sugar), `{"t":"PING"}`, etc.

## 9. Error codes

`INVALID_MAC INVALID_NONCE INVALID_TIMESTAMP INVALID_SEQUENCE INVALID_SESSION
SESSION_EXPIRED SESSION_TERMINATED INVALID_ORIGIN HANDSHAKE_FAILED
DOWNGRADE_DETECTED TIMEOUT DISCONNECTED UNSUPPORTED_PROTOCOL
UNSUPPORTED_PLATFORM_CHANNEL SERIALIZATION_FAILED DECRYPTION_FAILED
PAYLOAD_TOO_LARGE RATE_LIMITED CONFIG_INVALID`

Shape on all platforms: `{ code, message, docsUrl }` with
`docsUrl = https://securebridge.dev/errors/<kebab-code>`. Errors MUST NOT
echo attacker-controlled content.

## 10. Test vectors

| File                        | Covers                                                                    |
| --------------------------- | ------------------------------------------------------------------------- |
| `hkdf.json`                 | full key schedule incl. master and nonce prefix                           |
| `envelope-mac.json`         | canonical bytes, MAC input, MAC, final wire text                          |
| `aes-gcm.json`              | nonce construction, AAD bytes, ciphertext, tag                            |
| `handshake-transcript.json` | transcript MACs and FINISHED messages, keys derived from embedded randoms |
| `replay-window.json`        | accept/reject decision sequences                                          |

Vectors are generated once from the reference TS implementation
(`pnpm gen-vectors`, deterministic inputs) and asserted byte-exactly by
vitest, JUnit, and XCTest. CI fails if any platform diverges.
