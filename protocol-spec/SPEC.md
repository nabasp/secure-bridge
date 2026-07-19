# Secure Bridge Protocol — SB1

> **Status: draft.** This document is finalized from the implementation in Phase 8.
> Until then, the implementation prompt and TDD v1.2 are the working references.

Normative sections to be completed:

1. Wire format (canonical envelope serialization)
2. Handshake (CONNECT / HANDSHAKE / FINISHED / READY) and downgrade protection
3. Key schedule (HKDF-SHA256, directional keys)
4. Mode 2 (AES-256-GCM, nonce construction, AAD)
5. Receive-side validation order
6. Replay protection (timestamp window + bounded sliding cache)
7. Session lifecycle, resumption tokens, rekeying
8. Error codes
9. Test vectors (`test-vectors/*.json`)
