package com.termux.styling.security

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.Locale

object ThemeValidator {

    const val MAX_THEME_BYTES = 256 * 1024
    const val MAX_LINES = 1024
    const val MAX_LINE_LENGTH = 256

    private val VALID_KEY_REGEX = Regex(
        "^(foreground|background|cursor|color(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]))$"
    )
    private val VALID_COLOR_REGEX = Regex(
        "^(#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})|rgb:(?:[0-9a-fA-F]{2}|[0-9a-fA-F]{4})/(?:[0-9a-fA-F]{2}|[0-9a-fA-F]{4})/(?:[0-9a-fA-F]{2}|[0-9a-fA-F]{4}))$"
    )

    sealed class ValidationResult {
        data class Valid(val bytes: ByteArray, val entryCount: Int) : ValidationResult() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is Valid) return false
                return entryCount == other.entryCount && bytes.contentEquals(other.bytes)
            }

            override fun hashCode(): Int {
                var result = bytes.contentHashCode()
                result = 31 * result + entryCount
                return result
            }
        }

        data class Invalid(val reason: String) : ValidationResult()
    }

    fun validateStream(input: InputStream): ValidationResult {
        val bytes = AssetPathValidator.readBoundedBytes(input, MAX_THEME_BYTES)
            ?: return ValidationResult.Invalid("Theme file exceeds maximum allowed size")
        return validateBytes(bytes)
    }

    fun validateBytes(bytes: ByteArray): ValidationResult {
        if (bytes.isEmpty()) {
            return ValidationResult.Invalid("Theme file is empty")
        }
        if (bytes.size > MAX_THEME_BYTES) {
            return ValidationResult.Invalid("Theme file exceeds maximum allowed size")
        }
        if (bytes.any { it == 0.toByte() }) {
            return ValidationResult.Invalid("Theme file contains null bytes")
        }

        val text = try {
            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            return ValidationResult.Invalid("Theme file is not valid UTF-8")
        }

        if (AssetPathValidator.containsFormatOrBidiChar(text)) {
            return ValidationResult.Invalid("Theme file contains disallowed formatting or bidi characters")
        }

        // Reject bare CR characters (only LF and CRLF line endings are accepted).
        val normalized = text.replace("\r\n", "\n")
        if (normalized.contains('\r')) {
            return ValidationResult.Invalid("Theme file contains unsupported bare carriage returns")
        }

        val seenKeys = HashSet<String>()
        var lineNumber = 0
        var entryCount = 0

        for (rawLine in normalized.splitToSequence('\n')) {
            lineNumber++
            if (lineNumber > MAX_LINES) {
                return ValidationResult.Invalid("Theme file exceeds maximum line count")
            }
            if (rawLine.length > MAX_LINE_LENGTH) {
                return ValidationResult.Invalid("Line $lineNumber exceeds maximum length")
            }
            if (rawLine.any { ch ->
                    (ch.code < 0x20 && ch != '\t') ||
                        ch.code == 0x7F ||
                        (ch.isWhitespace() && ch != ' ' && ch != '\t')
                }
            ) {
                return ValidationResult.Invalid("Line $lineNumber contains disallowed control or whitespace characters")
            }

            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith('#') || line.startsWith('!')) {
                continue
            }

            val eqIdx = line.indexOf('=')
            val colonIdx = line.indexOf(':')
            val sepIdx = when {
                eqIdx >= 0 && colonIdx >= 0 -> minOf(eqIdx, colonIdx)
                eqIdx >= 0 -> eqIdx
                colonIdx >= 0 -> colonIdx
                else -> -1
            }

            if (sepIdx <= 0) {
                return ValidationResult.Invalid("Line $lineNumber is missing a valid key/value separator")
            }

            val key = line.substring(0, sepIdx).trim()
            val value = line.substring(sepIdx + 1).trim()

            if (!VALID_KEY_REGEX.matches(key)) {
                return ValidationResult.Invalid("Line $lineNumber contains an unexpected theme key")
            }
            if (!seenKeys.add(key.lowercase(Locale.ROOT))) {
                return ValidationResult.Invalid("Line $lineNumber contains a duplicate theme key")
            }
            if (!VALID_COLOR_REGEX.matches(value)) {
                return ValidationResult.Invalid("Line $lineNumber contains an invalid color value")
            }
            entryCount++
        }

        if (entryCount == 0) {
            return ValidationResult.Invalid("Theme file does not contain any valid color entries")
        }

        return ValidationResult.Valid(bytes, entryCount)
    }
}
