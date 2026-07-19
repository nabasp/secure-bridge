/**
 * @secure-bridge/web — browser SDK for Secure Bridge.
 *
 * Uses WebCrypto (SubtleCrypto) exclusively. Takes no security-relevant
 * configuration: origins, mode, and limits live on the native side only.
 */
export const SDK_NAME = '@secure-bridge/web' as const
