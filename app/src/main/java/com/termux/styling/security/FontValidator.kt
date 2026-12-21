package com.termux.styling.security

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

object FontValidator {

    const val MIN_FONT_BYTES = 12L
    const val MAX_FONT_BYTES = 20L * 1024L * 1024L // 20 MiB (largest bundled Nerd Font is ~9.4 MiB)
    const val MIN_TABLES = 1
    const val MAX_TABLES = 256
    private const val OFFSET_TABLE_SIZE = 12
    private const val TABLE_RECORD_SIZE = 16
    private const val COPY_BUFFER_SIZE = 16 * 1024

    // Supported SFNT magic headers (covers both TTF and OpenType CFF assets bundled with Termux:Styling).
    private val MAGIC_TTF = byteArrayOf(0x00, 0x01, 0x00, 0x00)
    private val MAGIC_OTTO = byteArrayOf('O'.code.toByte(), 'T'.code.toByte(), 'T'.code.toByte(), 'O'.code.toByte())
    private val MAGIC_TRUE = byteArrayOf('t'.code.toByte(), 'r'.code.toByte(), 'u'.code.toByte(), 'e'.code.toByte())
    private val MAGIC_TYP1 = byteArrayOf('t'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte(), '1'.code.toByte())

    private val REQUIRED_TABLES = setOf("head", "hhea", "maxp", "name", "cmap")

    sealed class ValidationResult {
        data class Valid(val totalBytes: Long, val format: String, val tableCount: Int) : ValidationResult()
        data class Invalid(val reason: String) : ValidationResult()
    }

    data class HeaderInfo(
        val format: String,
        val tableCount: Int,
        val directoryEnd: Long,
        val maxTableEnd: Long,
        val headerAndDirectoryBytes: ByteArray
    )

    fun hasValidExtension(fileName: String?): Boolean {
        if (fileName.isNullOrBlank()) return false
        return fileName.lowercase().endsWith(".ttf")
    }

    /**
     * Parses and validates the SFNT offset table and table directory in bounded memory.
     * Does not load the full font file into heap.
     */
    fun validateHeaderAndDirectory(input: InputStream): Result<HeaderInfo> {
        val offsetHeader = ByteArray(OFFSET_TABLE_SIZE)
        if (!readFully(input, offsetHeader)) {
            return Result.failure(IllegalArgumentException("Font file is truncated or empty"))
        }

        val format = identifyFormat(offsetHeader)
            ?: return Result.failure(IllegalArgumentException("Unsupported or invalid font header"))

        val numTables = readUInt16(offsetHeader, 4)
        if (numTables !in MIN_TABLES..MAX_TABLES) {
            return Result.failure(IllegalArgumentException("Font table count out of valid range"))
        }

        val dirSize = numTables * TABLE_RECORD_SIZE
        val dirEnd = (OFFSET_TABLE_SIZE + dirSize).toLong()
        if (dirEnd > MAX_FONT_BYTES) {
            return Result.failure(IllegalArgumentException("Font table directory exceeds size limit"))
        }

        val dirBytes = ByteArray(dirSize)
        if (!readFully(input, dirBytes)) {
            return Result.failure(IllegalArgumentException("Font table directory is truncated"))
        }

        val seenTables = HashSet<String>(numTables)
        var maxTableEnd = dirEnd

        for (i in 0 until numTables) {
            val base = i * TABLE_RECORD_SIZE
            for (j in 0 until 4) {
                val b = dirBytes[base + j].toInt() and 0xFF
                if (b < 0x20 || b > 0x7E) {
                    return Result.failure(IllegalArgumentException("Font table tag contains invalid bytes"))
                }
            }
            val tag = String(dirBytes, base, 4, Charsets.US_ASCII)
            val offset = readUInt32(dirBytes, base + 8)
            val length = readUInt32(dirBytes, base + 12)

            if (offset < dirEnd) {
                return Result.failure(IllegalArgumentException("Font table '$tag' overlaps directory header"))
            }
            if (length > MAX_FONT_BYTES || offset > MAX_FONT_BYTES - length) {
                return Result.failure(IllegalArgumentException("Font table '$tag' exceeds maximum allowed size"))
            }
            val end = offset + length
            if (end > maxTableEnd) {
                maxTableEnd = end
            }
            seenTables.add(tag)
        }

        val missing = REQUIRED_TABLES - seenTables
        if (missing.isNotEmpty()) {
            return Result.failure(IllegalArgumentException("Font is missing required SFNT tables"))
        }

        val combined = ByteArray(OFFSET_TABLE_SIZE + dirSize)
        System.arraycopy(offsetHeader, 0, combined, 0, OFFSET_TABLE_SIZE)
        System.arraycopy(dirBytes, 0, combined, OFFSET_TABLE_SIZE, dirSize)

        return Result.success(
            HeaderInfo(
                format = format,
                tableCount = numTables,
                directoryEnd = dirEnd,
                maxTableEnd = maxTableEnd,
                headerAndDirectoryBytes = combined
            )
        )
    }

    /**
     * Validates the font header and table directory while streaming the font to [output]
     * using a fixed 16 KiB buffer. Verifies final byte count covers all declared tables.
     */
    fun validateAndCopy(input: InputStream, output: OutputStream): ValidationResult {
        val headerResult = try {
            validateHeaderAndDirectory(input)
        } catch (e: IOException) {
            return ValidationResult.Invalid("Unable to read font header")
        }

        val header = headerResult.getOrElse { error ->
            return ValidationResult.Invalid(error.message ?: "Invalid font file")
        }

        output.write(header.headerAndDirectoryBytes)
        var totalBytes = header.headerAndDirectoryBytes.size.toLong()
        val buffer = ByteArray(COPY_BUFFER_SIZE)

        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            totalBytes += read
            if (totalBytes > MAX_FONT_BYTES) {
                return ValidationResult.Invalid("Font file exceeds maximum allowed size")
            }
            output.write(buffer, 0, read)
        }

        if (totalBytes < MIN_FONT_BYTES || totalBytes < header.maxTableEnd) {
            return ValidationResult.Invalid("Font file is truncated relative to its table directory")
        }

        return ValidationResult.Valid(totalBytes, header.format, header.tableCount)
    }

    private fun identifyFormat(header: ByteArray): String? = when {
        matchesMagic(header, MAGIC_TTF) -> "TTF"
        matchesMagic(header, MAGIC_OTTO) -> "OTF/CFF"
        matchesMagic(header, MAGIC_TRUE) -> "TTF(Apple)"
        matchesMagic(header, MAGIC_TYP1) -> "Type1(SFNT)"
        else -> null
    }

    private fun matchesMagic(header: ByteArray, magic: ByteArray): Boolean {
        if (header.size < magic.size) return false
        for (i in magic.indices) {
            if (header[i] != magic[i]) return false
        }
        return true
    }

    private fun readFully(input: InputStream, destination: ByteArray): Boolean {
        var offset = 0
        while (offset < destination.size) {
            val read = input.read(destination, offset, destination.size - offset)
            if (read == -1) return false
            offset += read
        }
        return true
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        val b0 = data[offset].toInt() and 0xFF
        val b1 = data[offset + 1].toInt() and 0xFF
        return (b0 shl 8) or b1
    }

    private fun readUInt32(data: ByteArray, offset: Int): Long {
        val b0 = data[offset].toLong() and 0xFFL
        val b1 = data[offset + 1].toLong() and 0xFFL
        val b2 = data[offset + 2].toLong() and 0xFFL
        val b3 = data[offset + 3].toLong() and 0xFFL
        return (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
    }
}
