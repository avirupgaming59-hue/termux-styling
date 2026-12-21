package com.termux.styling.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
    fun `asset filename rejects traversal, bidi overrides, wrong ext, null byte, and non-allowlisted names`() {
        val allowlist = setOf("dracula.properties")
        assertFalse(AssetPathValidator.isValidAssetFileName("../dracula.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName("sub/dracula.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName("..\\dracula.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName(".hidden.properties", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("dracula.properties\u0000.txt", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("drac\u202Eula.properties", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("dracula.ttf", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("evil.properties", ".properties", allowlist))
        assertFalse(AssetPathValidator.isValidAssetFileName("a".repeat(200) + ".properties", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName("", ".properties", null))
        assertFalse(AssetPathValidator.isValidAssetFileName(null, ".properties", null))
    }

    @Test
    fun `https url sanitizer permits only clean https domain urls`() {
        assertTrue(AssetPathValidator.isSafeHttpsUrl("https://github.com/termux/termux-styling"))
        assertTrue(AssetPathValidator.isSafeHttpsUrl("https://scripts.sil.org/OFL"))

        assertFalse(AssetPathValidator.isSafeHttpsUrl("http://scripts.sil.org/OFL"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("javascript:alert(1)"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("file:///etc/passwd"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("intent://evil.example"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://127.0.0.1/test"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://user:pass@example.com/"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://ex\u202Eample.com/"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl(""))
        assertFalse(AssetPathValidator.isSafeHttpsUrl(null))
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

        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "../.bashrc") is AssetPathValidator.DestinationResult.Unsafe)
        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "termux.properties") is AssetPathValidator.DestinationResult.Unsafe)
    }

    @Test
    fun `destination resolution blocks symlink escape and AtomicFile companion symlinks`() {
        val filesDir = tempFolder.newFolder("files")
        val termuxDir = File(filesDir, "home/.termux").apply { mkdirs() }
        val targetFile = File(tempFolder.root, "sensitive.txt").apply { writeText("original") }

        // Target symlink escape
        val link = File(termuxDir, "colors.properties").toPath()
        Files.createSymbolicLink(link, targetFile.toPath())
        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "colors.properties") is AssetPathValidator.DestinationResult.Unsafe)
        assertEquals("original", targetFile.readText())
        Files.delete(link)

        // AtomicFile .new symlink attack (even inside same directory)
        val sibling = File(termuxDir, "termux.properties").apply { writeText("keep") }
        val newLink = File(termuxDir, "colors.properties.new").toPath()
        Files.createSymbolicLink(newLink, sibling.toPath())
        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "colors.properties") is AssetPathValidator.DestinationResult.Unsafe)
        assertEquals("keep", sibling.readText())
    }

    @Test
    fun `destination resolution blocks symlinked termux directory`() {
        val filesDir = tempFolder.newFolder("files")
        val homeDir = File(filesDir, "home").apply { mkdirs() }
        val outsideDir = tempFolder.newFolder("outside")
        Files.createSymbolicLink(File(homeDir, ".termux").toPath(), outsideDir.toPath())

        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "font.ttf") is AssetPathValidator.DestinationResult.Unsafe)
    }

    @Test
    fun `bounded utf8 reader enforces limit and rejects null, invalid utf8, and bidi chars`() {
        assertEquals("License text", AssetPathValidator.readBoundedUtf8(ByteArrayInputStream("License text".toByteArray()), 64))
        assertNull(AssetPathValidator.readBoundedUtf8(ByteArrayInputStream("x".repeat(65).toByteArray()), 64))
        assertNull(AssetPathValidator.readBoundedUtf8(ByteArrayInputStream(byteArrayOf(65, 0, 66)), 64))
        assertNull(AssetPathValidator.readBoundedUtf8(ByteArrayInputStream(byteArrayOf(0xFF.toByte(), 0xFE.toByte())), 64))
        assertNull(AssetPathValidator.readBoundedUtf8(ByteArrayInputStream("hello\u202Eworld".toByteArray(StandardCharsets.UTF_8)), 64))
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
    fun `theme validator rejects malformed, duplicate, bidi, oversized, and dangerous payloads`() {
        assertTrue(ThemeValidator.validateBytes(ByteArray(0)) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("# comment only\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("evil_key=#ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("color256=#ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#ffffff\nforeground=#000000\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\u202E\n".toByteArray(StandardCharsets.UTF_8)) is ThemeValidator.ValidationResult.Invalid)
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
    fun `all bundled color assets pass strict theme validator`() {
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
    fun `font validator accepts valid sfnt with head magic and rejects forged or malformed fonts`() {
        val valid = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00), includeHeadMagic = true)
        val out = ByteArrayOutputStream()
        val result = FontValidator.validateAndCopy(ByteArrayInputStream(valid), out)
        assertTrue("Expected valid synthetic font, got $result", result is FontValidator.ValidationResult.Valid)
        assertEquals(valid.size.toLong(), out.toByteArray().size.toLong())

        // Forged polyglot missing 0x5F0F3CF5 head table magic
        val forged = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00), includeHeadMagic = false)
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(forged), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )

        // Duplicate table tag
        val dupTag = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head", "head", "hhea", "maxp", "name", "cmap"),
            includeHeadMagic = true
        )
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(dupTag), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )

        // Invalid magic (HTML/ELF/text)
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream("<html>not a font</html>".toByteArray()), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )

        // Truncated header & body
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(byteArrayOf(0, 1, 0, 0)), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )
        val truncated = valid.copyOf(valid.size - 10)
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(truncated), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )

        // Missing required table
        val missingTable = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head", "hhea", "maxp", "name"),
            includeHeadMagic = true
        )
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(missingTable), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )

        // Undersized head table (< 54 bytes)
        val shortHead = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            bodyLength = 32,
            includeHeadMagic = true
        )
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(shortHead), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )

        assertTrue(FontValidator.hasValidExtension("Hack.ttf"))
        assertFalse(FontValidator.hasValidExtension("Hack.apk"))
        assertFalse(FontValidator.hasValidExtension("Hack.ttf.sh"))
    }

    @Test
    fun `font validator rejects overlapping offset table records`() {
        val tables = listOf("head", "hhea", "maxp", "name", "cmap")
        val numTables = tables.size
        val buf = ByteBuffer.allocate(12 + numTables * 16 + 64)
        buf.put(byteArrayOf(0x00, 0x01, 0x00, 0x00))
        buf.putShort(numTables.toShort())
        buf.putShort(0); buf.putShort(0); buf.putShort(0)
        for (tag in tables) {
            buf.put(tag.toByteArray(StandardCharsets.US_ASCII))
            buf.putInt(0)
            buf.putInt(4) // overlaps SFNT header!
            buf.putInt(54)
        }
        assertTrue(
            FontValidator.validateAndCopy(ByteArrayInputStream(buf.array()), ByteArrayOutputStream())
                is FontValidator.ValidationResult.Invalid
        )
    }

    @Test
    fun `all bundled font assets pass strict font validator`() {
        val fontsDir = File("src/main/assets/fonts")
        assertTrue("Expected fonts assets dir at ${fontsDir.absolutePath}", fontsDir.isDirectory)
        val files = fontsDir.listFiles { f -> f.isFile && f.name.endsWith(".ttf") }.orEmpty()
        assertTrue("Expected bundled font files", files.isNotEmpty())

        for (file in files) {
            assertTrue(
                "Bundled font name failed validation: ${file.name}",
                AssetPathValidator.isValidAssetFileName(file.name, ".ttf")
            )
            val result = file.inputStream().use { input ->
                FontValidator.validateAndCopy(input, object : java.io.OutputStream() {
                    override fun write(b: Int) {}
                    override fun write(b: ByteArray, off: Int, len: Int) {}
                })
            }
            assertTrue("Bundled font failed validation: ${file.name} -> $result", result is FontValidator.ValidationResult.Valid)
        }
    }

    private fun buildSyntheticFont(
        magic: ByteArray,
        tables: List<String> = listOf("head", "hhea", "maxp", "name", "cmap"),
        bodyLength: Int = 64,
        includeHeadMagic: Boolean = true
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
        if (includeHeadMagic && bodyLength >= 16) {
            buf.putInt(dirEnd + 12, 0x5F0F3CF5)
        }
        return buf.array()
    }
}
