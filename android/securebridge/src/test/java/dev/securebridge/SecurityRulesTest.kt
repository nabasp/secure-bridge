package dev.securebridge

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Static enforcement of the hard security rules. */
class SecurityRulesTest {
    private fun mainSources(): List<File> {
        val root = listOf(File("src/main"), File("securebridge/src/main")).firstOrNull(File::exists)
            ?: error("cannot locate src/main from ${File(".").absolutePath}")
        return root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
    }

    @Test
    fun addJavascriptInterfaceAppearsNowhere() {
        val offenders = mainSources().filter { it.readText().contains("addJavascriptInterface") }
        assertTrue(
            "addJavascriptInterface is forbidden by the spec; found in: $offenders",
            offenders.isEmpty(),
        )
    }

    @Test
    fun urlSchemeInterceptionAppearsNowhere() {
        val offenders = mainSources().filter { it.readText().contains("shouldOverrideUrlLoading") }
        assertTrue(
            "URL-scheme interception is forbidden as a message channel; found in: $offenders",
            offenders.isEmpty(),
        )
    }

    @Test
    fun noPublicApiReturnsKeyMaterial() {
        // SessionKeys is internal; the public Bridge interface exposes no key
        // types. Verify SessionKeys never leaks into public signatures.
        val offenders = mainSources().filter { file ->
            file.readText().lines().any { line ->
                val trimmed = line.trim()
                (trimmed.startsWith("fun ") || trimmed.startsWith("val ")) &&
                    !trimmed.startsWith("private") && !trimmed.startsWith("internal") &&
                    trimmed.contains("SessionKeys") && !file.path.contains("internal")
            }
        }
        assertTrue("public API must never expose key material: $offenders", offenders.isEmpty())
    }
}
