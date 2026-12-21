package com.termux.styling.security

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.URISyntaxException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

object AssetPathValidator {

    const val FOLDER_COLORS = "colors"
    const val FOLDER_FONTS = "fonts"
    const val OUTPUT_COLORS = "colors.properties"
    const val OUTPUT_FONT = "font.ttf"
    const val TERMUX_PACKAGE = "com.termux"
    const val ACTION_RELOAD_STYLE = "com.termux.app.reload_style"
    const val MAX_ASSET_NAME_LENGTH = 128
    const val MAX_LICENSE_BYTES = 64 * 1024
    const val MAX_URL_LENGTH = 2048

    private val SAFE_FILE_NAME_REGEX = Regex("^[\\p{L}\\p{N}._+-]+$")
    private val IPV4_LITERAL_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val DOMAIN_HOST_REGEX = Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")
    private val BLOCKED_HOST_SUFFIXES = listOf(".local", ".internal", ".lan", ".localhost")
    private val ALLOWED_OUTPUT_NAMES = setOf(OUTPUT_COLORS, OUTPUT_FONT)
    private val ALLOWED_FOLDERS = setOf(FOLDER_COLORS, FOLDER_FONTS)

    sealed class DestinationResult {
        data class Safe(val termuxDir: File, val destinationFile: File) : DestinationResult()
        data class Unsafe(val reason: String) : DestinationResult()
    }

    fun isAllowedFolder(folder: String): Boolean = folder in ALLOWED_FOLDERS

    fun containsFormatOrBidiChar(text: String): Boolean {
        return text.any { ch ->
            Character.getType(ch) == Character.FORMAT.toInt()
        }
    }

    fun isValidAssetFileName(
        fileName: String?,
        expectedExtension: String,
        allowlist: Set<String>? = null
    ): Boolean = isValidAssetFileName(fileName, setOf(expectedExtension), allowlist)

    fun isValidAssetFileName(
        fileName: String?,
        expectedExtensions: Set<String>,
        allowlist: Set<String>? = null
    ): Boolean {
        if (fileName.isNullOrBlank() || expectedExtensions.isEmpty()) return false
        if (fileName.length > MAX_ASSET_NAME_LENGTH) return false
        if (fileName.contains('/') || fileName.contains('\\') || fileName.contains("..")) return false
        if (fileName.startsWith('.')) return false
        if (fileName.any { it == '\u0000' || it.code < 0x20 || it.code == 0x7F }) return false
        if (containsFormatOrBidiChar(fileName)) return false
        if (!SAFE_FILE_NAME_REGEX.matches(fileName)) return false
        val lower = fileName.lowercase()
        if (expectedExtensions.none { ext -> lower.endsWith(ext.lowercase()) }) return false
        if (allowlist != null && fileName !in allowlist) return false
        return true
    }

    fun safeLicenseAssetPath(folder: String, assetFileName: String?): String? {
        if (!isAllowedFolder(folder)) return null
        val allowedExts = if (folder == FOLDER_COLORS) setOf(".properties") else FontValidator.SUPPORTED_EXTENSIONS
        if (!isValidAssetFileName(assetFileName, allowedExts)) return null
        val name = assetFileName ?: return null

        val dotIndex = name.lastIndexOf('.')
        val baseName = if (dotIndex > 0) name.substring(0, dotIndex) else name
        val licenseName = "$baseName.txt"
        if (!isValidAssetFileName(licenseName, ".txt")) return null
        return "$folder/$licenseName"
    }

    /**
     * Allows only HTTPS URLs targeting valid public domain names on default port 443,
     * with no embedded credentials, whitespace/control chars, IP literals, or internal suffixes.
     */
    fun isSafeHttpsUrl(rawUrl: String?): Boolean {
        if (rawUrl.isNullOrBlank() || rawUrl.length > MAX_URL_LENGTH) return false
        if (containsFormatOrBidiChar(rawUrl)) return false
        if (rawUrl.any { it <= ' ' || it.code == 0x7F }) return false
        return try {
            val uri = URI(rawUrl)
            if (!"https".equals(uri.scheme, ignoreCase = true)) return false
            if (!uri.rawUserInfo.isNullOrEmpty()) return false
            if (uri.port != -1 && uri.port != 443) return false
            val host = uri.host?.lowercase() ?: return false
            if (host == "localhost" || host.contains(':') || IPV4_LITERAL_REGEX.matches(host)) return false
            if (BLOCKED_HOST_SUFFIXES.any { host.endsWith(it) }) return false
            DOMAIN_HOST_REGEX.matches(host)
        } catch (e: URISyntaxException) {
            false
        }
    }

    /**
     * Resolves and verifies that [outputFileName] (plus AtomicFile .new/.bak companions)
     * inside [filesDir]/home/.termux cannot escape or redirect via path traversal or symlinks.
     */
    fun resolveSafeDestination(
        filesDir: File,
        outputFileName: String,
        createTermuxDir: Boolean = true,
        rejectSymlinks: Boolean = true,
        symlinkChecker: (File) -> Boolean = ::defaultIsSymbolicLink
    ): DestinationResult {
        if (outputFileName !in ALLOWED_OUTPUT_NAMES) {
            return DestinationResult.Unsafe("Unexpected output filename")
        }
        if (filesDir.path.isBlank()) {
            return DestinationResult.Unsafe("Invalid base files directory")
        }

        return try {
            val canonicalFilesDir = filesDir.canonicalFile
            val homeDir = File(canonicalFilesDir, "home")
            if (rejectSymlinks && symlinkChecker(homeDir)) {
                return DestinationResult.Unsafe("Home directory must not be a symbolic link")
            }

            val canonicalHome = homeDir.canonicalFile
            val expectedHomePath = canonicalFilesDir.path + File.separator + "home"
            if (canonicalHome.path != expectedHomePath) {
                return DestinationResult.Unsafe("Home directory resolves outside app files directory")
            }

            val termuxDir = File(canonicalHome, ".termux")
            if (rejectSymlinks && symlinkChecker(termuxDir)) {
                return DestinationResult.Unsafe(".termux directory must not be a symbolic link")
            }

            val canonicalTermuxDir = termuxDir.canonicalFile
            val expectedTermuxPath = canonicalHome.path + File.separator + ".termux"
            if (canonicalTermuxDir.path != expectedTermuxPath) {
                return DestinationResult.Unsafe(".termux directory resolves outside Termux home")
            }

            if (createTermuxDir && !canonicalTermuxDir.isDirectory && !canonicalTermuxDir.mkdirs()) {
                return DestinationResult.Unsafe("Unable to create .termux directory")
            }

            // Reject symlinks on the target file and AtomicFile's .new / .bak companion paths.
            val companionNames = listOf(outputFileName, "$outputFileName.new", "$outputFileName.bak")
            for (name in companionNames) {
                val file = File(canonicalTermuxDir, name)
                if (rejectSymlinks && symlinkChecker(file)) {
                    return DestinationResult.Unsafe("Refusing symlink at $name")
                }
                val resolved = file.canonicalFile
                if (resolved.path != canonicalTermuxDir.path + File.separator + name) {
                    return DestinationResult.Unsafe("Path $name resolves outside .termux directory")
                }
            }

            val canonicalDest = File(canonicalTermuxDir, outputFileName).canonicalFile
            if (canonicalDest.isDirectory) {
                return DestinationResult.Unsafe("Destination path is a directory")
            }

            DestinationResult.Safe(canonicalTermuxDir, canonicalDest)
        } catch (e: IOException) {
            DestinationResult.Unsafe("Failed to resolve canonical destination path")
        } catch (e: SecurityException) {
            DestinationResult.Unsafe("Security policy blocked destination path access")
        }
    }

    /**
     * Pure-Java fallback symlink check compatible with API 21+.
     * On Android, TermuxStyleActivity supplies kernel-level lstat()/NIO symlink detection.
     */
    private fun defaultIsSymbolicLink(file: File): Boolean {
        return try {
            if (!file.exists() && file.canonicalPath == file.absolutePath) {
                false
            } else {
                file.canonicalPath != file.absolutePath
            }
        } catch (e: IOException) {
            true
        }
    }

    /**
     * Reads up to [maxBytes] bytes strictly, avoiding InputStream.available() truncation
     * and unbounded allocations. Returns null if stream exceeds [maxBytes].
     */
    fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray? {
        if (maxBytes < 0) return null
        val output = ByteArrayOutputStream(minOf(maxBytes, 8 * 1024))
        val buffer = ByteArray(4 * 1024)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            total += read
            if (total > maxBytes) return null
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }

    /**
     * Reads bounded UTF-8 text strictly, rejecting invalid byte sequences, null bytes,
     * and invisible formatting/bidirectional override characters.
     */
    fun readBoundedUtf8(input: InputStream, maxBytes: Int = MAX_LICENSE_BYTES): String? {
        val bytes = readBoundedBytes(input, maxBytes) ?: return null
        if (bytes.any { it == 0.toByte() }) return null
        return try {
            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val text = decoder.decode(ByteBuffer.wrap(bytes)).toString()
            if (containsFormatOrBidiChar(text)) null else text
        } catch (e: CharacterCodingException) {
            null
        }
    }
}
