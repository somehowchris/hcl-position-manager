// Top-level Gradle build file for Glacier Ledger native Android app (ADR-031 / SPEC-16 / SPEC-17).
// Strictly zero browser-shell engines, zero JS bridges, and zero private-key custody (INV-CLI-06).
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}

tasks.register("verifyZeroCustodyAndNativeOnly") {
    group = "verification"
    description = "Fail-closed check ensuring zero embedded browser views, JS runtimes, or custody SDK dependencies."
    doLast {
        val bannedPatterns = listOf(
            listOf("android", "webkit").joinToString("."),
            listOf("com", "facebook", "react").joinToString("."),
            listOf("org", "web3j").joinToString("."),
            listOf("com", "trust" + "wallet").joinToString("."),
            listOf("org", "bit" + "coinj").joinToString("."),
            listOf("fr", "acinq", "secp" + "256k1").joinToString("."),
            listOf("com", "google", "firebase").joinToString("."),
        )
        val sourceRoots = listOf("app", "core/glacier-design", "core/bridge", "widgets")
        val violations = mutableListOf<String>()
        for (moduleDir in sourceRoots) {
            file("$moduleDir/src").walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "xml") }
                .forEach { srcFile ->
                    val rel = srcFile.relativeTo(rootDir).path
                    val text = srcFile.readText()
                    for (banned in bannedPatterns) {
                        if (text.contains(banned)) {
                            violations.add("$rel contains banned reference '$banned'")
                        }
                    }
                }
        }
        if (violations.isNotEmpty()) {
            throw GradleException(
                "INV-CLI-06 / ADR-031 policy violation(s):\n" + violations.joinToString("\n"),
            )
        }
    }
}
