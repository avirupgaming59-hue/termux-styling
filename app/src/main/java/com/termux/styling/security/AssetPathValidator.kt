package com.termux.styling.security

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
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

    private val SAFE_FILE_NAME_REGEX = Regex("^[\\p{L}\\p{N}._+-]+$")
    private val ALLOWED_OUTPUT_NAMES = setOf(OUTPUT_COLORS, OUTPUT_FONT)
    private val ALLOWED_FOLDERS = setOf(FOLDER_COLORS, FOLDER_FONTS)

    sealed class DestinationResult {
        data class Safe(val termuxDir: File, val destinationFile: File) : DestinationResult()
        data class Unsafe(val reason: String) : DestinationResult()
    }

    fun isAllowedFolder(folder: String): Boolean = folder in ALLOWED_FOLDERS

    fun isValidAssetFileName(
        fileName: String?,
        expectedExtension: String,
        allowlist: Set<String>? = null
    ): Boolean {
        if (fileName.isNullOrBlank()) return false
        if (fileName.length > MAX_ASSET_NAME_LENGTH) return false
        if (fileName.contains('/') || fileName.contains('\\') || fileName.contains("..")) return false
        if (fileName.startsWith('.')) return false
        if (fileName.any { it == '\u0000' || it.code < 0x20 || it.code == 0x7F }) return false
        if (!SAFE_FILE_NAME_REGEX.matches(fileName)) return false
        if (!fileName.endsWith(expectedExtension)) return false
        if (allowlist != null && fileName !in allowlist) return false
        return true
    }

    fun safeLicenseAssetPath(folder: String, assetFileName: String?): String? {
        if (!isAllowedFolder(folder)) return null
        if (assetFileName.isNullOrBlank() || assetFileName.length > MAX_ASSET_NAME_LENGTH) return null
        if (assetFileName.contains('/') || assetFileName.contains('\\') || assetFileName.contains("..")) return null
        if (assetFileName.startsWith('.')) return null
        if (assetFileName.any { it == '\u0000' || it.code < 0x20 || it.code == 0x7F }) return null
        if (!SAFE_FILE_NAME_REGEX.matches(assetFileName)) return null

        val dotIndex = assetFileName.lastIndexOf('.')
        val baseName = if (dotIndex > 0) assetFileName.substring(0, dotIndex) else assetFileName
        val licenseName = "$baseName.txt"
        if (!isValidAssetFileName(licenseName, ".txt")) return null
        return "$folder/$licenseName"
    }

    /**
     * Resolves and verifies that [outputFileName] inside [filesDir]/home/.termux
     * does not escape its expected directory via path traversal or symlinks.
     */
    fun resolveSafeDestination(
        filesDir: File,
        outputFileName: String,
        createTermuxDir: Boolean = true
    ): DestinationResult {
        if (outputFileName !in ALLOWED_OUTPUT_NAMES) {
            return DestinationResult.Unsafe("Unexpected output filename")
        }

        return try {
            val canonicalFilesDir = filesDir.canonicalFile
            val homeDir = File(canonicalFilesDir, "home")
            val canonicalHome = homeDir.canonicalFile
            val expectedHomePath = canonicalFilesDir.path + File.separator + "home"
            if (canonicalHome.path != expectedHomePath) {
                return DestinationResult.Unsafe("Home directory resolves outside app files directory")
            }

            val termuxDir = File(canonicalHome, ".termux")
            val canonicalTermuxDir = termuxDir.canonicalFile
            val expectedTermuxPath = canonicalHome.path + File.separator + ".termux"
            if (canonicalTermuxDir.path != expectedTermuxPath) {
                return DestinationResult.Unsafe(".termux directory resolves outside Termux home")
            }

            if (createTermuxDir && !canonicalTermuxDir.isDirectory && !canonicalTermuxDir.mkdirs()) {
                return DestinationResult.Unsafe("Unable to create .termux directory")
            }

            val candidate = File(canonicalTermuxDir, outputFileName)
            val canonicalDest = candidate.canonicalFile
            val expectedDestPath = canonicalTermuxDir.path + File.separator + outputFileName
            if (canonicalDest.path != expectedDestPath) {
                return DestinationResult.Unsafe("Destination file resolves outside .termux directory")
            }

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
     * Reads up to [maxBytes] bytes strictly, avoiding InputStream.available() truncation
     * and unbounded allocations. Returns null if stream exceeds [maxBytes].
     */
    fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray? {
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
     * Reads bounded UTF-8 text strictly, rejecting invalid byte sequences and null bytes.
     */
    fun readBoundedUtf8(input: InputStream, maxBytes: Int = MAX_LICENSE_BYTES): String? {
        val bytes = readBoundedBytes(input, maxBytes) ?: return null
        if (bytes.any { it == 0.toByte() }) return null
        return try {
            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            null
        }
    }
}
