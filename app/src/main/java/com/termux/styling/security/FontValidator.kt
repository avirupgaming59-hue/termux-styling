package com.termux.styling.security

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

object FontValidator {

    const val MIN_FONT_BYTES = 12L
    const val MAX_FONT_BYTES = 20L * 1024L * 1024L // 20 MiB (largest bundled Nerd Font is ~9.4 MiB)
    const val MIN_TABLES = 1
    const val MAX_TABLES = 256
    val SUPPORTED_EXTENSIONS: Set<String> = setOf(".ttf", ".otf")

    private const val OFFSET_TABLE_SIZE = 12
    private const val TABLE_RECORD_SIZE = 16
    private const val COPY_BUFFER_SIZE = 16 * 1024
    private const val HEAD_HEADER_LENGTH = 16 // majorVersion(2) + minorVersion(2) + fontRevision(4) + checksumAdj(4) + magicNumber(4)
    private const val HEAD_MAGIC_OFFSET = 12
    private const val EXPECTED_HEAD_MAJOR_VERSION = 1
    private const val EXPECTED_HEAD_MINOR_VERSION = 0
    private const val EXPECTED_HEAD_MAGIC = 0x5F0F3CF5L

    // Supported SFNT magic headers (covers both TTF and OpenType CFF assets bundled with Termux:Styling).
    private val MAGIC_TTF = byteArrayOf(0x00, 0x01, 0x00, 0x00)
    private val MAGIC_OTTO = byteArrayOf('O'.code.toByte(), 'T'.code.toByte(), 'T'.code.toByte(), 'O'.code.toByte())
    private val MAGIC_TRUE = byteArrayOf('t'.code.toByte(), 'r'.code.toByte(), 'u'.code.toByte(), 'e'.code.toByte())
    private val MAGIC_TYP1 = byteArrayOf('t'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte(), '1'.code.toByte())

    private val MIN_TABLE_LENGTHS = mapOf(
        "head" to 54L,
        "hhea" to 36L,
        "maxp" to 6L,
        "name" to 6L,
        "cmap" to 4L
    )

    sealed class ValidationResult {
        data class Valid(val totalBytes: Long, val format: String, val tableCount: Int) : ValidationResult()
        data class Invalid(val reason: String) : ValidationResult()
    }

    private data class TableRange(val tag: String, val offset: Long, val end: Long)

    data class HeaderInfo(
        val format: String,
        val tableCount: Int,
        val directoryEnd: Long,
        val maxTableEnd: Long,
        val headTableOffset: Long,
        val offsetHeaderBytes: ByteArray,
        val directoryBytes: ByteArray
    )

    fun hasValidExtension(fileName: String?): Boolean {
        if (fileName.isNullOrBlank()) return false
        val lower = fileName.lowercase()
        return SUPPORTED_EXTENSIONS.any { lower.endsWith(it) }
    }

    /**
     * Parses and validates the SFNT offset table and table directory in bounded memory.
     * Rejects duplicate tags, zero-length tables, unaligned offsets, overlapping table regions,
     * overflow bounds, missing required tables, and undersized specification tables.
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
        val ranges = ArrayList<TableRange>(numTables)
        var maxTableEnd = dirEnd
        var headTableOffset = -1L

        for (i in 0 until numTables) {
            val base = i * TABLE_RECORD_SIZE
            for (j in 0 until 4) {
                val b = dirBytes[base + j].toInt() and 0xFF
                if (b < 0x20 || b > 0x7E) {
                    return Result.failure(IllegalArgumentException("Font table tag contains invalid bytes"))
                }
            }
            val tag = String(dirBytes, base, 4, Charsets.US_ASCII)
            if (!seenTables.add(tag)) {
                return Result.failure(IllegalArgumentException("Font contains duplicate table tag '$tag'"))
            }

            val offset = readUInt32(dirBytes, base + 8)
            val length = readUInt32(dirBytes, base + 12)

            if (length == 0L) {
                return Result.failure(IllegalArgumentException("Font table '$tag' has zero length"))
            }
            if (offset < dirEnd) {
                return Result.failure(IllegalArgumentException("Font table '$tag' overlaps directory header"))
            }
            if (offset % 4L != 0L) {
                return Result.failure(IllegalArgumentException("Font table '$tag' offset is not 4-byte aligned"))
            }
            if (length > MAX_FONT_BYTES || offset > MAX_FONT_BYTES - length) {
                return Result.failure(IllegalArgumentException("Font table '$tag' exceeds maximum allowed size"))
            }
            val minLen = MIN_TABLE_LENGTHS[tag]
            if (minLen != null && length < minLen) {
                return Result.failure(IllegalArgumentException("Font table '$tag' is smaller than specification minimum"))
            }
            if (tag == "head") {
                headTableOffset = offset
            }

            val end = offset + length
            if (end > maxTableEnd) {
                maxTableEnd = end
            }
            ranges.add(TableRange(tag, offset, end))
        }

        // Verify no two SFNT tables overlap each other.
        ranges.sortBy { it.offset }
        for (i in 1 until ranges.size) {
            val prev = ranges[i - 1]
            val curr = ranges[i]
            if (prev.end > curr.offset) {
                return Result.failure(
                    IllegalArgumentException("Font tables '${prev.tag}' and '${curr.tag}' overlap")
                )
            }
        }

        val missing = MIN_TABLE_LENGTHS.keys - seenTables
        if (missing.isNotEmpty() || headTableOffset < 0L) {
            return Result.failure(IllegalArgumentException("Font is missing required SFNT tables"))
        }

        return Result.success(
            HeaderInfo(
                format = format,
                tableCount = numTables,
                directoryEnd = dirEnd,
                maxTableEnd = maxTableEnd,
                headTableOffset = headTableOffset,
                offsetHeaderBytes = offsetHeader,
                directoryBytes = dirBytes
            )
        )
    }

    /**
     * Validates SFNT header, table directory (alignment, uniqueness, non-overlap), and `head`
     * table version (1.0) + magic number (0x5F0F3CF5) while streaming with a 16 KiB buffer.
     * Note: header/table validation lowers risk of malformed inputs but does not replace OS font parsing safety.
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

        output.write(header.offsetHeaderBytes)
        output.write(header.directoryBytes)
        var totalBytes = (header.offsetHeaderBytes.size + header.directoryBytes.size).toLong()

        val headStart = header.headTableOffset
        val headEnd = headStart + HEAD_HEADER_LENGTH
        val headHeaderBytes = ByteArray(HEAD_HEADER_LENGTH)
        var capturedHeadBytes = 0

        val buffer = ByteArray(COPY_BUFFER_SIZE)
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            val chunkStart = totalBytes
            val chunkEnd = chunkStart + read
            if (chunkEnd > MAX_FONT_BYTES) {
                return ValidationResult.Invalid("Font file exceeds maximum allowed size")
            }

            if (capturedHeadBytes < HEAD_HEADER_LENGTH && chunkEnd > headStart && chunkStart < headEnd) {
                val overlapStart = maxOf(chunkStart, headStart)
                val overlapEnd = minOf(chunkEnd, headEnd)
                val srcPos = (overlapStart - chunkStart).toInt()
                val dstPos = (overlapStart - headStart).toInt()
                val count = (overlapEnd - overlapStart).toInt()
                System.arraycopy(buffer, srcPos, headHeaderBytes, dstPos, count)
                capturedHeadBytes += count
            }

            output.write(buffer, 0, read)
            totalBytes = chunkEnd
        }

        if (totalBytes < MIN_FONT_BYTES || totalBytes < header.maxTableEnd) {
            return ValidationResult.Invalid("Font file is truncated relative to its table directory")
        }
        if (capturedHeadBytes != HEAD_HEADER_LENGTH) {
            return ValidationResult.Invalid("Font head table header is missing")
        }

        val majorVersion = readUInt16(headHeaderBytes, 0)
        val minorVersion = readUInt16(headHeaderBytes, 2)
        if (majorVersion != EXPECTED_HEAD_MAJOR_VERSION || minorVersion != EXPECTED_HEAD_MINOR_VERSION) {
            return ValidationResult.Invalid("Unsupported font head table version")
        }

        val headMagic = readUInt32(headHeaderBytes, HEAD_MAGIC_OFFSET)
        if (headMagic != EXPECTED_HEAD_MAGIC) {
            return ValidationResult.Invalid("Font head table magic signature is invalid")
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
