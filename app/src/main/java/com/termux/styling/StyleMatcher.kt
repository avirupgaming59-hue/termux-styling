package com.termux.styling

import com.termux.styling.security.AssetPathValidator
import com.termux.styling.security.FontValidator
import com.termux.styling.security.ThemeValidator
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Pure-JVM helper to identify the currently installed Termux color theme or font
 * by comparing SHA-256 digests against bundled assets without exposing raw paths.
 */
object StyleMatcher {

    val DEFAULT_COLOR_MARKER_BYTES: ByteArray =
        "# Using default color theme.".toByteArray(StandardCharsets.UTF_8)

    private const val CHECK_PREFIX = "\u2713 "
    private const val HEX_CHARS = "0123456789abcdef"

    /**
     * Streams up to [maxBytes] from [input] and returns the lowercase hex SHA-256 digest,
     * or null if the stream exceeds [maxBytes].
     */
    fun computeBoundedSha256(input: InputStream, maxBytes: Long): String? {
        if (maxBytes < 0L) return null
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(16 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            total += read
            if (total > maxBytes) return null
            digest.update(buffer, 0, read)
        }
        return toHex(digest.digest())
    }

    /**
     * Convenience wrapper that selects the appropriate strict cap for themes or fonts.
     */
    fun maxBytesFor(colors: Boolean): Long {
        return if (colors) ThemeValidator.MAX_THEME_BYTES.toLong() else FontValidator.MAX_FONT_BYTES
    }

    /**
     * Matches the installed file digest (or empty/default marker) against bundled asset digests.
     *
     * Returns:
     * - [DEFAULT_FILENAME] if the file is missing/empty (font) or equals [DEFAULT_COLOR_MARKER_BYTES] (color),
     * - the matching bundled asset filename if found,
     * - or null if a custom/unmatched file is currently installed.
     */
    fun matchInstalledAsset(
        installedDigest: String?,
        installedLength: Long?,
        colors: Boolean,
        assetDigests: Map<String, String>
    ): String? {
        if (installedDigest == null || installedLength == null) {
            return DEFAULT_FILENAME
        }
        if (colors) {
            if (installedLength == 0L || installedDigest == defaultColorMarkerDigest()) {
                return DEFAULT_FILENAME
            }
        } else {
            if (installedLength == 0L) {
                return DEFAULT_FILENAME
            }
        }
        for ((fileName, digest) in assetDigests) {
            if (digest == installedDigest) {
                return fileName
            }
        }
        return null
    }

    /**
     * Formats an entry label with a leading checkmark when it represents the active style.
     */
    fun formatPickerLabel(displayName: String, isActive: Boolean): String {
        return if (isActive) CHECK_PREFIX + displayName else displayName
    }

    /**
     * Checks whether a display name returned by a Storage Access Framework document query
     * has an acceptable extension for custom import. Content itself is always validated
     * strictly by [ThemeValidator] or [FontValidator] regardless of extension.
     */
    fun isPlausibleImportFileName(displayName: String?, colors: Boolean): Boolean {
        if (displayName.isNullOrBlank()) return false
        if (AssetPathValidator.containsFormatOrBidiChar(displayName)) return false
        val lower = displayName.lowercase(java.util.Locale.ROOT)
        return if (colors) {
            lower.endsWith(".properties")
        } else {
            FontValidator.hasValidExtension(lower)
        }
    }

    fun defaultColorMarkerDigest(): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(DEFAULT_COLOR_MARKER_BYTES)
        return toHex(digest)
    }

    private fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }
}
