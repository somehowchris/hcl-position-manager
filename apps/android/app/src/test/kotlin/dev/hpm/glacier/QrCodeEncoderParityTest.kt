package dev.hpm.glacier

import dev.hpm.glacier.signing.IsoQrCodeEncoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * Bit-exact parity tests for [IsoQrCodeEncoder] (GF(256) LUT Reed-Solomon, hoisted 8-mask
 * evaluation, and horizontal dark-run merging for single-path Canvas rendering).
 */
class QrCodeEncoderParityTest {

    private fun matrixSha256Hex(matrix: IsoQrCodeEncoder.QrMatrix): String {
        val raw = ByteArray(matrix.modules.size) { idx -> if (matrix.modules[idx]) 1 else 0 }
        val digest = MessageDigest.getInstance("SHA-256").digest(raw)
        val hex = "0123456789abcdef"
        val chars = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            chars[i * 2] = hex[v ushr 4]
            chars[i * 2 + 1] = hex[v and 0x0F]
        }
        return String(chars)
    }

    @Test
    fun isoQrCodeEncoderProducesBitExactMatricesAcrossVersions1Through12() {
        // Fail-closed on empty and oversized (> 367 B Version 12-L) payloads
        assertNull(IsoQrCodeEncoder.encodeText(""))
        assertNull(IsoQrCodeEncoder.encodeBytes(ByteArray(0)))
        assertNull(IsoQrCodeEncoder.encodeBytes(ByteArray(368) { 'H'.code.toByte() }))

        val cases = listOf(
            Triple("A", 1 to IsoQrCodeEncoder.EcLevel.M, "f5c1d2ce63a03b40b0cd134c86a84c77b36022a5dea44063a691a98595e1ce6a"),
            Triple(
                """{"chainId":8453,"to":"0x3333333333333333333333333333333333333333","nonce":42,"data":"0x"}""",
                6 to IsoQrCodeEncoder.EcLevel.M,
                "3928a744febb85666e6ac7e60f03f680080f2db9bb19f49e252f74667d5d03ce",
            ),
            Triple("H".repeat(287), 12 to IsoQrCodeEncoder.EcLevel.M, "36d597499dd5bc249abf3b293533fac1e2461af34d97f607a529fb739c7e765a"),
            Triple("H".repeat(367), 12 to IsoQrCodeEncoder.EcLevel.L, "7b010417329da599e8bf6a180fbb2009b7ee944e3e754b2daf8ab20b58bdfb8a"),
        )

        for ((payload, expectedSpec, expectedSha256) in cases) {
            val matrix = IsoQrCodeEncoder.encodeText(payload)
            assertNotNull("Expected non-null matrix for payload len=${payload.length}", matrix)
            val m = matrix!!
            assertEquals(expectedSpec.first, m.version)
            assertEquals(expectedSpec.second, m.ecLevel)
            assertEquals(17 + m.version * 4, m.size)
            assertTrue(m.isDark(3, 3))
            assertTrue(m.isDark(m.size - 4, 3))
            assertTrue(m.isDark(3, m.size - 4))
            assertTrue(m.isDark(8, m.size - 8))
            assertEquals("QR matrix SHA-256 mismatch for len=${payload.length}", expectedSha256, matrixSha256Hex(m))
        }
    }

    @Test
    fun extractDarkRunsReconstructsEveryModuleBitForBitWithoutOverlap() {
        val sampleLengths = intArrayOf(1, 14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 320, 367)
        for (len in sampleLengths) {
            val payload = ByteArray(len) { idx -> ('A'.code + (idx % 26)).toByte() }
            val matrix = IsoQrCodeEncoder.encodeBytes(payload)
            assertNotNull(matrix)
            val m = matrix!!
            val runs = IsoQrCodeEncoder.extractDarkRuns(m)
            val darkCells = m.modules.count { it }
            assertTrue("Expected horizontal run merging to compress dark cells ($darkCells -> ${runs.size})", runs.size < darkCells)

            val reconstructed = BooleanArray(m.modules.size)
            for (packed in runs) {
                val y = packed ushr 16
                val startX = (packed ushr 8) and 0xFF
                val endX = packed and 0xFF
                assertTrue(y in 0 until m.size)
                assertTrue(startX in 0 until endX && endX <= m.size)
                for (x in startX until endX) {
                    val idx = y * m.size + x
                    assertFalse("Dark runs must never overlap at ($x, $y)", reconstructed[idx])
                    reconstructed[idx] = true
                }
            }
            assertTrue(
                "Merged dark runs must reconstruct exact QR module bitmap for len=$len",
                m.modules.contentEquals(reconstructed),
            )
        }
    }
}
