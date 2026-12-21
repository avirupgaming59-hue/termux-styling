package com.termux.styling.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files

class SecurityValidatorsTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // --- AssetPathValidator tests ---

    @Test
    fun `asset filename accepts valid names including unicode accents`() {
        val allowlist = setOf("dracula.properties", "rosé-pine.properties", "JetBrains-Mono.ttf")
        assertTrue(AssetPathValidator.isValidAssetFileName("dracula.properties", ".properties", allowlist))
        assertTrue(AssetPathValidator.isValidAssetFileName("rosé-pine.properties", ".properties", allowlist))
        assertTrue(AssetPathValidator.isValidAssetFileName("JetBrains-Mono.ttf", ".ttf", allowlist))
    }

    @Test
    fun `asset filename rejects path traversal, wrong extension, null byte, and non-allowlisted names`() {
        val allowlist = setOf("dracula.properties")
        assertFalse(AssetPathValidator.isValidAssetFileName("../dracula.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName("sub/dracula.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName("..\\dracula.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName(".hidden.properties", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("dracula.properties\u0000.txt", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("dracula.ttf", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("evil.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName("a".repeat(200) + ".properties", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName(null, ".properties", null))
    }

    @Test
    fun `license path derivation rejects traversal and invalid folders`() {
        assertEquals("colors/catppuccin-mocha.txt", AssetPathValidator.safeLicenseAssetPath("colors", "catppuccin-mocha.properties"))
        assertEquals("fonts/Fira-Code.txt", AssetPathValidator.safeLicenseAssetPath("fonts", "Fira-Code.ttf"))
        assertNull(AssetPathValidator.safeLicenseAssetPath("etc", "passwd"))
        assertNull(AssetPathValidator.safeLicenseAssetPath("colors", "../../etc/passwd"))
        assertNull(AssetPathValidator.safeLicenseAssetPath("fonts", "sub/font.ttf"))
    }

    @Test
    fun `destination resolution allows valid termux files and blocks unexpected filenames`() {
        val filesDir = tempFolder.newFolder("files")
        val result = AssetPathValidator.resolveSafeDestination(filesDir, "colors.properties")
        assertTrue(result is AssetPathValidator.DestinationResult.Safe)
        val safe = result as AssetPathValidator.DestinationResult.Safe
        assertEquals("colors.properties", safe.destinationFile.name)
        assertEquals(".termux", safe.termuxDir.name)

        val bad = AssetPathValidator.resolveSafeDestination(filesDir, "../.bashrc")
        assertTrue(bad is AssetPathValidator.DestinationResult.Unsafe)

        val arbitrary = AssetPathValidator.resolveSafeDestination(filesDir, "termux.properties")
        assertTrue(arbitrary is AssetPathValidator.DestinationResult.Unsafe)
    }

    @Test
    fun `destination resolution blocks symlink escape outside termux directory`() {
        val filesDir = tempFolder.newFolder("files")
        val termuxDir = File(filesDir, "home/.termux").apply { mkdirs() }
        val targetFile = File(tempFolder.root, "sensitive.txt").apply { writeText("original") }
        val link = File(termuxDir, "colors.properties").toPath()
        Files.createSymbolicLink(link, targetFile.toPath())

        val result = AssetPathValidator.resolveSafeDestination(filesDir, "colors.properties")
        assertTrue(result is AssetPathValidator.DestinationResult.Unsafe)
        assertEquals("original", targetFile.readText())
    }

    @Test
    fun `destination resolution blocks symlinked termux directory`() {
        val filesDir = tempFolder.newFolder("files")
        val homeDir = File(filesDir, "home").apply { mkdirs() }
        val outsideDir = tempFolder.newFolder("outside")
        Files.createSymbolicLink(File(homeDir, ".termux").toPath(), outsideDir.toPath())

        val result = AssetPathValidator.resolveSafeDestination(filesDir, "font.ttf")
        assertTrue(result is AssetPathValidator.DestinationResult.Unsafe)
    }

    @Test
    fun `bounded utf8 reader enforces limit, rejects null bytes and invalid utf8`() {
        val ok = AssetPathValidator.readBoundedUtf8(ByteArrayInputStream("License text".toByteArray()), 64)
        assertEquals("License text", ok)

        val tooBig = AssetPathValidator.readBoundedUtf8(ByteArrayInputStream("x".repeat(65).toByteArray()), 64)
        assertNull(tooBig)

        val hasNull = AssetPathValidator.readBoundedUtf8(ByteArrayInputStream(byteArrayOf(65, 0, 66)), 64)
        assertNull(hasNull)

        val badUtf8 = AssetPathValidator.readBoundedUtf8(ByteArrayInputStream(byteArrayOf(0xFF.toByte(), 0xFE.toByte())), 64)
        assertNull(badUtf8)
    }

    // --- ThemeValidator tests ---

    @Test
    fun `theme validator accepts valid termux color formats and comments`() {
        val theme = """
            # Sample theme
            ! Alternate comment
            foreground=#ffffff
            background=#000
            cursor=#aabbccdd
            color0: rgb:12/34/56
            color255 = rgb:abcd/ef01/2345
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val result = ThemeValidator.validateBytes(theme)
        assertTrue(result is ThemeValidator.ValidationResult.Valid)
        assertEquals(5, (result as ThemeValidator.ValidationResult.Valid).entryCount)
    }

    @Test
    fun `theme validator rejects malformed, oversized, and dangerous theme payloads`() {
        assertTrue(ThemeValidator.validateBytes(ByteArray(0)) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("# comment only\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("evil_key=#ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("color256=#ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=notacolor\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#12345\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground #ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\u0000\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\u001b[31m\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte())) is ThemeValidator.ValidationResult.Invalid)

        val tooLarge = ByteArray(ThemeValidator.MAX_THEME_BYTES + 1) { '#'.code.toByte() }
        assertTrue(ThemeValidator.validateBytes(tooLarge) is ThemeValidator.ValidationResult.Invalid)

        val tooManyLines = (1..(ThemeValidator.MAX_LINES + 5)).joinToString("\n") { "# c" }.toByteArray()
        assertTrue(ThemeValidator.validateBytes(tooManyLines) is ThemeValidator.ValidationResult.Invalid)
    }

    @Test
    fun `all bundled color assets pass theme validator`() {
        val colorsDir = File("src/main/assets/colors")
        assertTrue("Expected colors assets dir at ${colorsDir.absolutePath}", colorsDir.isDirectory)
        val files = colorsDir.listFiles { f -> f.isFile && f.name.endsWith(".properties") }.orEmpty()
        assertTrue("Expected bundled color files", files.isNotEmpty())

        for (file in files) {
            assertTrue(
                "Bundled color name failed validation: ${file.name}",
                AssetPathValidator.isValidAssetFileName(file.name, ".properties")
            )
            val result = file.inputStream().use { ThemeValidator.validateStream(it) }
            assertTrue("Bundled theme failed validation: ${file.name} -> $result", result is ThemeValidator.ValidationResult.Valid)
        }
    }

    // --- FontValidator tests ---

    @Test
    fun `font validator accepts synthetic valid sfnt and rejects malformed fonts`() {
        val valid = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00), bodyLength = 64)
        val out = ByteArrayOutputStream()
        val result = FontValidator.validateAndCopy(ByteArrayInputStream(valid), out)
        assertTrue("Expected valid synthetic font, got $result", result is FontValidator.ValidationResult.Valid)
        assertEquals(valid.size.toLong(), out.toByteArray().size.toLong())

        // Invalid magic (HTML/ELF/text)
        assertTrue(
            FontValidator.validateAndCopy(
                ByteArrayInputStream("<html>not a font</html>".toByteArray()),
                ByteArrayOutputStream()
            ) is FontValidator.ValidationResult.Invalid
        )

        // Truncated header
        assertTrue(
            FontValidator.validateAndCopy(
                ByteArrayInputStream(byteArrayOf(0, 1, 0, 0)),
                ByteArrayOutputStream()
            ) is FontValidator.ValidationResult.Invalid
        )

        // Truncated body relative to table directory
        val truncated = valid.copyOf(valid.size - 10)
        assertTrue(
            FontValidator.validateAndCopy(
                ByteArrayInputStream(truncated),
                ByteArrayOutputStream()
            ) is FontValidator.ValidationResult.Invalid
        )

        // Missing required table
        val missingTable = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head", "hhea", "maxp", "name")
        )
        assertTrue(
            FontValidator.validateAndCopy(
                ByteArrayInputStream(missingTable),
                ByteArrayOutputStream()
            ) is FontValidator.ValidationResult.Invalid
        )

        // Extension check
        assertTrue(FontValidator.hasValidExtension("Hack.ttf"))
        assertFalse(FontValidator.hasValidExtension("Hack.apk"))
        assertFalse(FontValidator.hasValidExtension("Hack.ttf.sh"))
    }

    @Test
    fun `font validator rejects overlapping offset and overflow table records`() {
        val tables = listOf("head", "hhea", "maxp", "name", "cmap")
        val numTables = tables.size
        val buf = ByteBuffer.allocate(12 + numTables * 16 + 16)
        buf.put(byteArrayOf(0x00, 0x01, 0x00, 0x00))
        buf.putShort(numTables.toShort())
        buf.putShort(0); buf.putShort(0); buf.putShort(0)
        for (tag in tables) {
            buf.put(tag.toByteArray(StandardCharsets.US_ASCII))
            buf.putInt(0) // checksum
            buf.putInt(4) // overlaps SFNT header!
            buf.putInt(8)
        }
        val result = FontValidator.validateAndCopy(ByteArrayInputStream(buf.array()), ByteArrayOutputStream())
        assertTrue(result is FontValidator.ValidationResult.Invalid)
    }

    @Test
    fun `all bundled font assets pass font validator`() {
        val fontsDir = File("src/main/assets/fonts")
        assertTrue("Expected fonts assets dir at ${fontsDir.absolutePath}", fontsDir.isDirectory)
        val files = fontsDir.listFiles { f -> f.isFile && f.name.endsWith(".ttf") }.orEmpty()
        assertTrue("Expected bundled font files", files.isNotEmpty())

        for (file in files) {
            assertTrue(
                "Bundled font name failed validation: ${file.name}",
                AssetPathValidator.isValidAssetFileName(file.name, ".ttf")
            )
            val nullOut = ByteArrayOutputStream(1024)
            val result = file.inputStream().use { input ->
                FontValidator.validateAndCopy(input, object : java.io.OutputStream() {
                    override fun write(b: Int) {}
                    override fun write(b: ByteArray, off: Int, len: Int) {}
                })
            }
            assertNotNull(nullOut)
            assertTrue("Bundled font failed validation: ${file.name} -> $result", result is FontValidator.ValidationResult.Valid)
        }
    }

    private fun buildSyntheticFont(
        magic: ByteArray,
        tables: List<String> = listOf("head", "hhea", "maxp", "name", "cmap"),
        bodyLength: Int = 32
    ): ByteArray {
        val numTables = tables.size
        val dirEnd = 12 + numTables * 16
        val buf = ByteBuffer.allocate(dirEnd + bodyLength)
        buf.put(magic)
        buf.putShort(numTables.toShort())
        buf.putShort(0); buf.putShort(0); buf.putShort(0)
        for (tag in tables) {
            buf.put(tag.toByteArray(StandardCharsets.US_ASCII))
            buf.putInt(0)
            buf.putInt(dirEnd)
            buf.putInt(bodyLength)
        }
        return buf.array()
    }
}
