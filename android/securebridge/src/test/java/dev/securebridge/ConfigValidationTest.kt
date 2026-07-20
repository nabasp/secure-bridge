package dev.securebridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Fail-fast config validation: every hard rule has a test. */
class ConfigValidationTest {
    private fun config(block: BridgeConfig.() -> Unit): BridgeConfig =
        BridgeConfig().apply(block)

    private fun assertInvalid(expectedFragment: String, block: BridgeConfig.() -> Unit) {
        try {
            config(block).validate { }
            fail("expected CONFIG_INVALID")
        } catch (e: BridgeException) {
            assertEquals(ErrorCode.CONFIG_INVALID, e.code)
            assertTrue("message should mention: $expectedFragment\nwas: ${e.message}",
                e.message!!.contains(expectedFragment))
            assertEquals("https://securebridge.dev/errors/config-invalid", e.docsUrl)
        }
    }

    @Test
    fun rejectsEmptyOriginList() = assertInvalid("allowedOrigins is empty") {
        allowedOrigins = emptyList()
    }

    @Test
    fun rejectsWildcardOrigin() = assertInvalid("*") {
        allowedOrigins = listOf("*")
    }

    @Test
    fun rejectsHttpOrigin() = assertInvalid("http://insecure.example") {
        allowedOrigins = listOf("http://insecure.example")
    }

    @Test
    fun rejectsHttpLocalhostWithoutDebug() = assertInvalid("debug") {
        allowedOrigins = listOf("http://localhost:5173")
        debug = false
    }

    @Test
    fun allowsHttpLocalhostInDebug() {
        config {
            allowedOrigins = listOf("http://localhost:5173")
            debug = true
        }.validate { }
    }

    @Test
    fun rejectsFileOriginWithoutDangerousFlag() = assertInvalid("dangerouslyAllowFileOrigin") {
        allowedOrigins = listOf("file://")
    }

    @Test
    fun allowsFileOriginWithDangerousFlagAndWarns() {
        val warnings = mutableListOf<String>()
        config {
            allowedOrigins = listOf("file://")
            dangerouslyAllowFileOrigin = true
        }.validate { warnings.add(it) }
        assertTrue(warnings.any { it.contains("dangerouslyAllowFileOrigin") })
    }

    @Test
    fun rejectsGarbageOrigin() = assertInvalid("not a valid origin") {
        allowedOrigins = listOf("app.company.com") // missing scheme
    }

    @Test
    fun warnsOnSubdomainWildcard() {
        val warnings = mutableListOf<String>()
        config {
            allowedOrigins = listOf("https://*.company.com")
        }.validate { warnings.add(it) }
        assertTrue(warnings.any { it.contains("Subdomain wildcard") })
    }

    @Test
    fun warnsOnAllDangerousFlags() {
        val warnings = mutableListOf<String>()
        config {
            allowedOrigins = listOf("https://app.company.com")
            dangerouslyDisableRateLimit = true
            dangerouslyEnableDebugInRelease = true
        }.validate { warnings.add(it) }
        assertTrue(warnings.any { it.contains("dangerouslyDisableRateLimit") })
        assertTrue(warnings.any { it.contains("dangerouslyEnableDebugInRelease") })
    }

    @Test
    fun rejectsNonPositiveLimits() = assertInvalid("Limits must be positive") {
        allowedOrigins = listOf("https://app.company.com")
        maxMessageBytes = 0
    }

    @Test
    fun validConfigPasses() {
        config {
            allowedOrigins = listOf("https://app.company.com", "https://company.com")
            mode = Mode.ENCRYPTED
        }.validate { fail("no warnings expected") }
    }
}
