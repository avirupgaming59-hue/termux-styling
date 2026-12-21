package com.termux.styling

import com.termux.styling.security.FontValidator
import com.termux.styling.security.ThemeValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import kotlin.math.pow

class CommunityFixesTest {

    @Test
    fun `style matcher computes bounded sha256 and rejects oversized stream`() {
        val sample = "foreground=#ffffff\nbackground=#000000\n".toByteArray(StandardCharsets.UTF_8)
        val hash = StyleMatcher.computeBoundedSha256(ByteArrayInputStream(sample), 1024L)
        assertNotNull(hash)
        assertEquals(64, hash!!.length)
        assertEquals(hash, StyleMatcher.computeBoundedSha256(ByteArrayInputStream(sample), sample.size.toLong()))
        assertNull(StyleMatcher.computeBoundedSha256(ByteArrayInputStream(sample), (sample.size - 1).toLong()))
        assertNull(StyleMatcher.computeBoundedSha256(ByteArrayInputStream(sample), -1L))
    }

    @Test
    fun `style matcher identifies default, bundled, and custom installed styles`() {
        val markerHash = StyleMatcher.defaultColorMarkerDigest()
        val draculaBytes = "foreground=#f8f8f2\nbackground=#282a36\n".toByteArray(StandardCharsets.UTF_8)
        val draculaHash = StyleMatcher.computeBoundedSha256(ByteArrayInputStream(draculaBytes), 1024L)!!
        val customHash = StyleMatcher.computeBoundedSha256(
            ByteArrayInputStream("foreground=#112233\nbackground=#ddeeff\n".toByteArray(StandardCharsets.UTF_8)),
            1024L
        )!!
        val assets = mapOf("dracula.properties" to draculaHash)

        assertEquals(DEFAULT_FILENAME, StyleMatcher.matchInstalledAsset(null, null, true, assets))
        assertEquals(DEFAULT_FILENAME, StyleMatcher.matchInstalledAsset(markerHash, StyleMatcher.DEFAULT_COLOR_MARKER_BYTES.size.toLong(), true, assets))
        assertEquals(DEFAULT_FILENAME, StyleMatcher.matchInstalledAsset("ignored", 0L, false, emptyMap()))
        assertEquals("dracula.properties", StyleMatcher.matchInstalledAsset(draculaHash, draculaBytes.size.toLong(), true, assets))
        assertNull(StyleMatcher.matchInstalledAsset(customHash, 40L, true, assets))
    }

    @Test
    fun `picker label and import filename checks behave safely`() {
        assertEquals("\u2713 Dracula", StyleMatcher.formatPickerLabel("Dracula", true))
        assertEquals("Dracula", StyleMatcher.formatPickerLabel("Dracula", false))

        assertTrue(StyleMatcher.isPlausibleImportFileName("custom.properties", colors = true))
        assertTrue(StyleMatcher.isPlausibleImportFileName("MyFont.OTF", colors = false))
        assertTrue(StyleMatcher.isPlausibleImportFileName("MyFont.ttf", colors = false))
        assertFalse(StyleMatcher.isPlausibleImportFileName("evil.apk", colors = false))
        assertFalse(StyleMatcher.isPlausibleImportFileName("evil.sh", colors = true))
        assertFalse(StyleMatcher.isPlausibleImportFileName("bad\u202E.properties", colors = true))
        assertFalse(StyleMatcher.isPlausibleImportFileName("", colors = true))
        assertFalse(StyleMatcher.isPlausibleImportFileName(null, colors = false))
    }

    @Test
    fun `all bundled themes define foreground, background, and cursor and pass validator`() {
        val colorsDir = File("src/main/assets/colors")
        val files = colorsDir.listFiles { f -> f.isFile && f.name.endsWith(".properties") }.orEmpty().sortedBy { it.name }
        assertTrue("Expected at least 116 bundled themes, found ${files.size}", files.size >= 116)

        val missingCore = ArrayList<String>()
        for (file in files) {
            val result = file.inputStream().use { ThemeValidator.validateStream(it) }
            assertTrue("Theme failed validation: ${file.name} -> $result", result is ThemeValidator.ValidationResult.Valid)

            val props = parseProps(file)
            val missing = listOf("foreground", "background", "cursor").filter { it !in props }
            if (missing.isNotEmpty()) {
                missingCore.add("${file.name}:$missing")
            }
        }
        assertTrue("Themes missing core fg/bg/cursor keys: $missingCore", missingCore.isEmpty())
    }

    @Test
    fun `fixed and newly added themes meet WCAG AA contrast requirements`() {
        val colorsDir = File("src/main/assets/colors")
        val targets = listOf(
            "gnometerm-new.properties",
            "gnometerm-new-light.properties",
            "gnometerm.properties",
            "rydgel.properties",
            "amber.properties",
            "black-on-white.properties",
            "white-on-black.properties",
            "material.properties",
            "neon.properties",
            "gruvbox-dark.properties",
            "gruvbox-light.properties"
        )
        for (name in targets) {
            val props = parseProps(File(colorsDir, name))
            val fg = parseHexRgb(props.getValue("foreground"))
            val bg = parseHexRgb(props.getValue("background"))
            val cursor = parseHexRgb(props.getValue("cursor"))
            val fgContrast = contrastRatio(fg, bg)
            val cursorContrast = contrastRatio(cursor, bg)
            assertTrue("Low fg/bg contrast ($fgContrast) in $name", fgContrast >= 4.5)
            assertTrue("Low cursor/bg contrast ($cursorContrast) in $name", cursorContrast >= 1.5)
        }

        // Verify light variant keeps white/bright-white ANSI colors readable (#166/#245).
        val gnomeLight = parseProps(File(colorsDir, "gnometerm-new-light.properties"))
        val bg = parseHexRgb(gnomeLight.getValue("background"))
        assertTrue(contrastRatio(parseHexRgb(gnomeLight.getValue("color7")), bg) >= 4.5)
        assertTrue(contrastRatio(parseHexRgb(gnomeLight.getValue("color15")), bg) >= 4.5)
    }

    @Test
    fun `bundled fonts count and key compatibility assets remain valid`() {
        val fontsDir = File("src/main/assets/fonts")
        val fonts = fontsDir.listFiles { f -> f.isFile && FontValidator.hasValidExtension(f.name) }.orEmpty()
        assertEquals(26, fonts.size)
        assertTrue(File(fontsDir, "GNU-FreeFont.ttf").isFile)
        assertTrue(File(fontsDir, "DejaVu-Sans-Mono.ttf").isFile)

        val sink = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        for (font in listOf("GNU-FreeFont.ttf", "DejaVu-Sans-Mono.ttf", "JetBrains-Mono.ttf")) {
            val res = File(fontsDir, font).inputStream().use { FontValidator.validateAndCopy(it, sink) }
            assertTrue("Font failed validation: $font", res is FontValidator.ValidationResult.Valid)
        }
    }

    private fun parseProps(file: File): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        file.forEachLine(StandardCharsets.UTF_8) { raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("!")) return@forEachLine
            val eq = line.indexOf('=')
            val col = line.indexOf(':')
            val sep = when {
                eq >= 0 && col >= 0 -> minOf(eq, col)
                eq >= 0 -> eq
                else -> col
            }
            if (sep > 0) {
                out[line.substring(0, sep).trim()] = line.substring(sep + 1).trim()
            }
        }
        return out
    }

    private fun parseHexRgb(hex: String): Triple<Int, Int, Int> {
        val clean = hex.removePrefix("#")
        require(clean.length == 6) { "Expected 6-digit hex color: $hex" }
        return Triple(
            clean.substring(0, 2).toInt(16),
            clean.substring(2, 4).toInt(16),
            clean.substring(4, 6).toInt(16)
        )
    }

    private fun relativeLuminance(rgb: Triple<Int, Int, Int>): Double {
        fun channel(v: Int): Double {
            val s = v / 255.0
            return if (s <= 0.03928) s / 12.92 else ((s + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * channel(rgb.first) + 0.7152 * channel(rgb.second) + 0.0722 * channel(rgb.third)
    }

    private fun contrastRatio(a: Triple<Int, Int, Int>, b: Triple<Int, Int, Int>): Double {
        val l1 = relativeLuminance(a)
        val l2 = relativeLuminance(b)
        val bright = maxOf(l1, l2)
        val dark = minOf(l1, l2)
        return (bright + 0.05) / (dark + 0.05)
    }
}
