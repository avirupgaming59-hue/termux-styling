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
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files

class SecurityValidatorsTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // --- AssetPathValidator tests ---

    @Test
    fun `asset filename accepts valid names including unicode accents and otf extension`() {
        val colorAllow = setOf("dracula.properties", "rosé-pine.properties")
        val fontAllow = setOf("JetBrains-Mono.ttf", "SourceCode.otf")
        assertTrue(AssetPathValidator.isValidAssetFileName("dracula.properties", ".properties", colorAllow))
        assertTrue(AssetPathValidator.isValidAssetFileName("rosé-pine.properties", ".properties", colorAllow))
        assertTrue(AssetPathValidator.isValidAssetFileName("JetBrains-Mono.ttf", FontValidator.SUPPORTED_EXTENSIONS, fontAllow))
        assertTrue(AssetPathValidator.isValidAssetFileName("SourceCode.otf", FontValidator.SUPPORTED_EXTENSIONS, fontAllow))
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
    fun `https url sanitizer permits only clean public https domain urls on default port`() {
        assertTrue(AssetPathValidator.isSafeHttpsUrl("https://github.com/termux/termux-styling"))
        assertTrue(AssetPathValidator.isSafeHttpsUrl("https://scripts.sil.org:443/OFL"))

        assertFalse(AssetPathValidator.isSafeHttpsUrl("http://scripts.sil.org/OFL"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://example.com:8443/path"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://localhost/test"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://router.local/test"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://service.internal/test"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://127.0.0.1/test"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://[::1]/test"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://user:pass@example.com/"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://example.com/a b"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("https://ex\u202Eample.com/"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("javascript:alert(1)"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("file:///etc/passwd"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl("intent://evil.example"))
        assertFalse(AssetPathValidator.isSafeHttpsUrl(""))
        assertFalse(AssetPathValidator.isSafeHttpsUrl(null))
    }

    @Test
    fun `license path derivation enforces allowed folder and asset extension`() {
        assertEquals("colors/catppuccin-mocha.txt", AssetPathValidator.safeLicenseAssetPath("colors", "catppuccin-mocha.properties"))
        assertEquals("fonts/Fira-Code.txt", AssetPathValidator.safeLicenseAssetPath("fonts", "Fira-Code.ttf"))
        assertEquals("fonts/SourceCode.txt", AssetPathValidator.safeLicenseAssetPath("fonts", "SourceCode.otf"))
        assertNull(AssetPathValidator.safeLicenseAssetPath("colors", "dracula.txt"))
        assertNull(AssetPathValidator.safeLicenseAssetPath("fonts", "bad.apk"))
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
        assertTrue(AssetPathValidator.resolveSafeDestination(File(""), "colors.properties") is AssetPathValidator.DestinationResult.Unsafe)
    }

    @Test
    fun `destination resolution blocks symlink escape and AtomicFile companion symlinks`() {
        val filesDir = tempFolder.newFolder("files")
        val termuxDir = File(filesDir, "home/.termux").apply { mkdirs() }
        val targetFile = File(tempFolder.root, "sensitive.txt").apply { writeText("original") }

        val link = File(termuxDir, "colors.properties").toPath()
        Files.createSymbolicLink(link, targetFile.toPath())
        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "colors.properties") is AssetPathValidator.DestinationResult.Unsafe)
        assertEquals("original", targetFile.readText())
        Files.delete(link)

        val sibling = File(termuxDir, "termux.properties").apply { writeText("keep") }
        val newLink = File(termuxDir, "colors.properties.new").toPath()
        Files.createSymbolicLink(newLink, sibling.toPath())
        assertTrue(AssetPathValidator.resolveSafeDestination(filesDir, "colors.properties") is AssetPathValidator.DestinationResult.Unsafe)
        Files.delete(newLink)

        val bakLink = File(termuxDir, "colors.properties.bak").toPath()
        Files.createSymbolicLink(bakLink, sibling.toPath())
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
        assertNull(AssetPathValidator.readBoundedBytes(ByteArrayInputStream(ByteArray(1)), -1))
    }

    // --- ThemeValidator tests ---

    @Test
    fun `theme validator accepts valid termux color formats and CRLF line endings`() {
        val theme = (
            "# Sample theme\r\n" +
                "! Alternate comment\r\n" +
                "foreground=#ffffff\r\n" +
                "background=#000\r\n" +
                "cursor=#aabbccdd\r\n" +
                "color0: rgb:12/34/56\r\n" +
                "color255 = rgb:abcd/ef01/2345\r\n"
            ).toByteArray(StandardCharsets.UTF_8)

        val result = ThemeValidator.validateBytes(theme)
        assertTrue(result is ThemeValidator.ValidationResult.Valid)
        assertEquals(5, (result as ThemeValidator.ValidationResult.Valid).entryCount)
    }

    @Test
    fun `theme validator rejects malformed, duplicate, bare CR, unicode ws, bidi, oversized, and long-line payloads`() {
        assertTrue(ThemeValidator.validateBytes(ByteArray(0)) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("# comment only\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("evil_key=#ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("color256=#ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#ffffff\nforeground=#000000\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\rbackground=#000\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=\u00A0#fff\n".toByteArray(StandardCharsets.UTF_8)) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\u202E\n".toByteArray(StandardCharsets.UTF_8)) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=notacolor\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#12345\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground #ffffff\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\u0000\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes("foreground=#fff\u001b[31m\n".toByteArray()) is ThemeValidator.ValidationResult.Invalid)
        assertTrue(ThemeValidator.validateBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte())) is ThemeValidator.ValidationResult.Invalid)

        val longLine = ("# " + "a".repeat(ThemeValidator.MAX_LINE_LENGTH + 10) + "\nforeground=#fff\n").toByteArray()
        assertTrue(ThemeValidator.validateBytes(longLine) is ThemeValidator.ValidationResult.Invalid)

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
    fun `font validator accepts valid synthetic TTF and OTF with consistent extensions`() {
        val validTtf = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00))
        val outTtf = ByteArrayOutputStream()
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(validTtf), outTtf) is FontValidator.ValidationResult.Valid)
        assertEquals(validTtf.size.toLong(), outTtf.toByteArray().size.toLong())

        val validOtf = buildSyntheticFont(magic = "OTTO".toByteArray(StandardCharsets.US_ASCII))
        val resOtf = FontValidator.validateAndCopy(ByteArrayInputStream(validOtf), ByteArrayOutputStream())
        assertTrue(resOtf is FontValidator.ValidationResult.Valid)
        assertEquals("OTF/CFF", (resOtf as FontValidator.ValidationResult.Valid).format)

        assertTrue(FontValidator.hasValidExtension("Hack.ttf"))
        assertTrue(FontValidator.hasValidExtension("SourceCode.otf"))
        assertTrue(FontValidator.hasValidExtension("UPPER.OTF"))
        assertFalse(FontValidator.hasValidExtension("Hack.apk"))
        assertFalse(FontValidator.hasValidExtension("Hack.ttf.sh"))
    }

    @Test
    fun `font validator rejects forged, overlapping, unaligned, zero-length, dup-tag, bad-version, and truncated fonts`() {
        // Forged head magic
        val forgedMagic = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00), headMagic = 0x12345678)
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(forgedMagic), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Unsupported head major version (v2.0)
        val badVersion = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00), headMajor = 2)
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(badVersion), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Duplicate table tag
        val dupTag = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head" to 56, "head" to 56, "hhea" to 36, "maxp" to 8, "name" to 8, "cmap" to 8)
        )
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(dupTag), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Overlapping table regions
        val overlapping = buildOverlappingFont()
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(overlapping), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Unaligned table offset (not divisible by 4)
        val unaligned = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00), startOffsetBump = 2)
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(unaligned), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Zero-length table
        val zeroLen = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head" to 56, "hhea" to 36, "maxp" to 8, "name" to 8, "cmap" to 4, "post" to 0)
        )
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(zeroLen), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Undersized head table (< 54 bytes)
        val shortHead = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head" to 32, "hhea" to 36, "maxp" to 8, "name" to 8, "cmap" to 4)
        )
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(shortHead), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Missing required table
        val missingTable = buildSyntheticFont(
            magic = byteArrayOf(0x00, 0x01, 0x00, 0x00),
            tables = listOf("head" to 56, "hhea" to 36, "maxp" to 8, "name" to 8)
        )
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(missingTable), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Truncated body & non-font payload
        val valid = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00))
        val truncated = valid.copyOf(valid.size - 8)
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(truncated), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream("<html>not a font</html>".toByteArray()), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(byteArrayOf(0, 1, 0, 0)), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)
    }

    @Test
    fun `font validator rejects directory overlap and oversized stream`() {
        val tables = listOf("head", "hhea", "maxp", "name", "cmap")
        val buf = ByteBuffer.allocate(12 + tables.size * 16 + 64)
        buf.put(byteArrayOf(0x00, 0x01, 0x00, 0x00))
        buf.putShort(tables.size.toShort())
        buf.putShort(0); buf.putShort(0); buf.putShort(0)
        for (tag in tables) {
            buf.put(tag.toByteArray(StandardCharsets.US_ASCII))
            buf.putInt(0)
            buf.putInt(4) // overlaps SFNT header!
            buf.putInt(56)
        }
        assertTrue(FontValidator.validateAndCopy(ByteArrayInputStream(buf.array()), ByteArrayOutputStream()) is FontValidator.ValidationResult.Invalid)

        // Oversized stream without allocating 20 MiB in heap
        val valid = buildSyntheticFont(magic = byteArrayOf(0x00, 0x01, 0x00, 0x00))
        val oversizedStream = object : java.io.InputStream() {
            private var pos = 0L
            private val total = FontValidator.MAX_FONT_BYTES + 1024L
            override fun read(): Int = if (pos >= total) -1 else {
                val idx = pos++; if (idx < valid.size) valid[idx.toInt()].toInt() and 0xFF else 0
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (pos >= total) return -1
                val count = minOf(len.toLong(), total - pos).toInt()
                for (i in 0 until count) {
                    val idx = pos + i
                    b[off + i] = if (idx < valid.size) valid[idx.toInt()] else 0
                }
                pos += count
                return count
            }
        }
        val sink = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        assertTrue(FontValidator.validateAndCopy(oversizedStream, sink) is FontValidator.ValidationResult.Invalid)
    }

    @Test
    fun `all bundled font assets pass strict font validator`() {
        val fontsDir = File("src/main/assets/fonts")
        assertTrue("Expected fonts assets dir at ${fontsDir.absolutePath}", fontsDir.isDirectory)
        val files = fontsDir.listFiles { f -> f.isFile && FontValidator.hasValidExtension(f.name) }.orEmpty()
        assertTrue("Expected bundled font files", files.isNotEmpty())

        for (file in files) {
            assertTrue(
                "Bundled font name failed validation: ${file.name}",
                AssetPathValidator.isValidAssetFileName(file.name, FontValidator.SUPPORTED_EXTENSIONS)
            )
            val result = file.inputStream().use { input ->
                FontValidator.validateAndCopy(input, object : OutputStream() {
                    override fun write(b: Int) {}
                    override fun write(b: ByteArray, off: Int, len: Int) {}
                })
            }
            assertTrue("Bundled font failed validation: ${file.name} -> $result", result is FontValidator.ValidationResult.Valid)
        }
    }

    private fun buildSyntheticFont(
        magic: ByteArray,
        tables: List<Pair<String, Int>> = listOf("head" to 56, "hhea" to 36, "maxp" to 8, "name" to 8, "cmap" to 4),
        headMajor: Int = 1,
        headMinor: Int = 0,
        headMagic: Int = 0x5F0F3CF5,
        startOffsetBump: Int = 0
    ): ByteArray {
        val dirEnd = 12 + tables.size * 16
        var cursor = ((dirEnd + 3) / 4) * 4 + startOffsetBump
        val offsets = ArrayList<Int>(tables.size)
        var headOffset = -1
        for ((tag, len) in tables) {
            offsets.add(cursor)
            if (tag == "head") headOffset = cursor
            cursor += ((len + 3) / 4) * 4
        }

        val buf = ByteBuffer.allocate(cursor)
        buf.put(magic)
        buf.putShort(tables.size.toShort())
        buf.putShort(0); buf.putShort(0); buf.putShort(0)
        for (i in tables.indices) {
            val (tag, len) = tables[i]
            buf.put(tag.toByteArray(StandardCharsets.US_ASCII))
            buf.putInt(0)
            buf.putInt(offsets[i])
            buf.putInt(len)
        }
        if (headOffset >= 0 && headOffset + 16 <= buf.capacity()) {
            buf.putShort(headOffset, headMajor.toShort())
            buf.putShort(headOffset + 2, headMinor.toShort())
            buf.putInt(headOffset + 12, headMagic)
        }
        return buf.array()
    }

    private fun buildOverlappingFont(): ByteArray {
        val tables = listOf("head" to 56, "hhea" to 36, "maxp" to 8, "name" to 8, "cmap" to 4)
        val dirEnd = 12 + tables.size * 16
        val buf = ByteBuffer.allocate(dirEnd + 64)
        buf.put(byteArrayOf(0x00, 0x01, 0x00, 0x00))
        buf.putShort(tables.size.toShort())
        buf.putShort(0); buf.putShort(0); buf.putShort(0)
        for ((tag, len) in tables) {
            buf.put(tag.toByteArray(StandardCharsets.US_ASCII))
            buf.putInt(0)
            buf.putInt(dirEnd) // intentionally overlaps every other table at dirEnd
            buf.putInt(len)
        }
        buf.putShort(dirEnd, 1)
        buf.putInt(dirEnd + 12, 0x5F0F3CF5)
        return buf.array()
    }
}
