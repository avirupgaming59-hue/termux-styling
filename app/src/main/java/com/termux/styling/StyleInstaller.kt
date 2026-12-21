package com.termux.styling

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import android.util.Log
import com.termux.styling.security.AssetPathValidator
import com.termux.styling.security.FontValidator
import com.termux.styling.security.SignatureTrustPolicy
import com.termux.styling.security.ThemeValidator
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * Handles trust verification against com.termux, read-only active style detection,
 * and hardened atomic installation of both bundled assets and SAF-imported user files.
 */
internal object StyleInstaller {

    private const val TAG = "termux"

    sealed class Outcome {
        data object Success : Outcome()
        data class Failure(val messageResId: Int) : Outcome()
    }

    /**
     * Resolves the currently active bundled asset filename (or [DEFAULT_FILENAME], or null for custom).
     * Performs strictly read-only, symlink-safe, bounded SHA-256 checks without mutating Termux files.
     */
    fun detectActiveStyle(
        appContext: Context,
        myPackageName: String,
        assetsFolder: String,
        candidateFiles: List<String>,
        colors: Boolean
    ): String? {
        if (!AssetPathValidator.isAllowedFolder(assetsFolder)) return null

        val termuxContext = try {
            val pm = appContext.packageManager
            if (!verifyTermuxTrust(pm, myPackageName)) return null
            val ctx = appContext.createPackageContext(AssetPathValidator.TERMUX_PACKAGE, 0)
            if (ctx.packageName != AssetPathValidator.TERMUX_PACKAGE) return null
            ctx
        } catch (e: Exception) {
            return null
        }

        val outputFile = if (colors) AssetPathValidator.OUTPUT_COLORS else AssetPathValidator.OUTPUT_FONT
        val dest = AssetPathValidator.resolveSafeDestination(
            filesDir = termuxContext.filesDir,
            outputFileName = outputFile,
            createTermuxDir = false,
            rejectSymlinks = true,
            symlinkChecker = ::isSymbolicLink
        )
        val safeFile = (dest as? AssetPathValidator.DestinationResult.Safe)?.destinationFile ?: return null
        if (!safeFile.exists()) {
            return DEFAULT_FILENAME
        }

        val maxBytes = StyleMatcher.maxBytesFor(colors)
        val installedInfo = readRegularFileDigest(safeFile, maxBytes) ?: return null
        val (installedDigest, installedLength) = installedInfo

        if (installedLength == 0L ||
            (colors && installedDigest == StyleMatcher.defaultColorMarkerDigest())
        ) {
            return DEFAULT_FILENAME
        }

        val assetDigests = HashMap<String, String>(candidateFiles.size)
        for (fileName in candidateFiles) {
            val assetPath = "$assetsFolder/$fileName"
            val assetLength = try {
                appContext.assets.openFd(assetPath).use { it.length }
            } catch (e: IOException) {
                -1L // Asset is compressed in APK; fall back to streaming hash.
            }
            if (assetLength >= 0L && assetLength != installedLength) {
                continue
            }
            try {
                appContext.assets.open(assetPath).use { input ->
                    val hash = StyleMatcher.computeBoundedSha256(input, maxBytes)
                    if (hash != null) {
                        assetDigests[fileName] = hash
                    }
                }
            } catch (e: IOException) {
                // Skip unreadable asset; do not break picker.
            }
        }

        return StyleMatcher.matchInstalledAsset(
            installedDigest = installedDigest,
            installedLength = installedLength,
            colors = colors,
            assetDigests = assetDigests
        )
    }

    /**
     * Installs a validated bundled asset (or resets to default) into Termux's private ~/.termux directory.
     */
    fun installBundledAsset(
        appContext: Context,
        myPackageName: String,
        assetsFolder: String,
        selectedFileName: String,
        isDefaultChoice: Boolean,
        colors: Boolean
    ): Outcome {
        val outputFile = if (colors) AssetPathValidator.OUTPUT_COLORS else AssetPathValidator.OUTPUT_FONT
        return if (isDefaultChoice) {
            installValidated(
                appContext = appContext,
                myPackageName = myPackageName,
                outputFile = outputFile,
                colors = colors,
                isDefaultChoice = true,
                openSource = { null }
            )
        } else {
            installValidated(
                appContext = appContext,
                myPackageName = myPackageName,
                outputFile = outputFile,
                colors = colors,
                isDefaultChoice = false,
                openSource = { appContext.assets.open("$assetsFolder/$selectedFileName") }
            )
        }
    }

    /**
     * Installs a user-chosen file from a Storage Access Framework InputStream through
     * the exact same validation, symlink, UID, AtomicFile, and POSIX 0600 checks.
     */
    fun installImportedStream(
        appContext: Context,
        myPackageName: String,
        colors: Boolean,
        openSource: () -> InputStream?
    ): Outcome {
        val outputFile = if (colors) AssetPathValidator.OUTPUT_COLORS else AssetPathValidator.OUTPUT_FONT
        return installValidated(
            appContext = appContext,
            myPackageName = myPackageName,
            outputFile = outputFile,
            colors = colors,
            isDefaultChoice = false,
            openSource = openSource
        )
    }

    private fun installValidated(
        appContext: Context,
        myPackageName: String,
        outputFile: String,
        colors: Boolean,
        isDefaultChoice: Boolean,
        openSource: () -> InputStream?
    ): Outcome {
        val termuxContext = try {
            val pm = appContext.packageManager
            if (!verifyTermuxTrust(pm, myPackageName)) {
                return Outcome.Failure(R.string.error_termux_signature_mismatch)
            }
            val ctx = appContext.createPackageContext(AssetPathValidator.TERMUX_PACKAGE, 0)
            if (ctx.packageName != AssetPathValidator.TERMUX_PACKAGE) {
                return Outcome.Failure(R.string.error_termux_signature_mismatch)
            }
            ctx
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "Termux package not found", e)
            return Outcome.Failure(R.string.error_termux_not_found)
        } catch (e: SecurityException) {
            Log.w(TAG, "Security error accessing Termux package context", e)
            return Outcome.Failure(R.string.error_termux_signature_mismatch)
        }

        val destination = AssetPathValidator.resolveSafeDestination(
            filesDir = termuxContext.filesDir,
            outputFileName = outputFile,
            createTermuxDir = true,
            rejectSymlinks = true,
            symlinkChecker = ::isSymbolicLink
        )

        val safeDestination = when (destination) {
            is AssetPathValidator.DestinationResult.Safe -> destination
            is AssetPathValidator.DestinationResult.Unsafe -> {
                Log.w(TAG, "Blocked unsafe write destination for $outputFile: ${destination.reason}")
                return Outcome.Failure(R.string.error_unsafe_path)
            }
        }

        if (!enforceAndVerifyOwnerOnlyMode(safeDestination.termuxDir, SignatureTrustPolicy.MODE_OWNER_DIR)) {
            return Outcome.Failure(R.string.error_permission_failed)
        }

        // Validate theme bytes completely before touching the destination file.
        val validatedColorBytes: ByteArray? = if (colors && !isDefaultChoice) {
            val source = try {
                openSource()
            } catch (e: Exception) {
                Log.w(TAG, "Failed to open theme stream", e)
                return Outcome.Failure(R.string.error_import_failed)
            } ?: return Outcome.Failure(R.string.error_import_failed)

            val result = try {
                source.use { input -> ThemeValidator.validateStream(input) }
            } catch (e: IOException) {
                Log.w(TAG, "Failed to read theme stream", e)
                return Outcome.Failure(R.string.error_invalid_theme)
            }
            when (result) {
                is ThemeValidator.ValidationResult.Valid -> result.bytes
                is ThemeValidator.ValidationResult.Invalid -> {
                    Log.w(TAG, "Rejected theme content: ${result.reason}")
                    return Outcome.Failure(R.string.error_invalid_theme)
                }
            }
        } else {
            null
        }

        // Re-verify destination and AtomicFile companions immediately before startWrite to narrow TOCTOU window.
        val recheck = AssetPathValidator.resolveSafeDestination(
            filesDir = termuxContext.filesDir,
            outputFileName = outputFile,
            createTermuxDir = false,
            rejectSymlinks = true,
            symlinkChecker = ::isSymbolicLink
        )
        if (recheck !is AssetPathValidator.DestinationResult.Safe) {
            Log.w(TAG, "Pre-write destination verification failed for $outputFile")
            return Outcome.Failure(R.string.error_unsafe_path)
        }

        val atomicFile = AtomicFile(recheck.destinationFile)
        var out: FileOutputStream? = null
        try {
            val stream = atomicFile.startWrite()
            out = stream

            // Verify opened file descriptor refers to a regular file owned by our UID.
            val fdStat = Os.fstat(stream.fd)
            if (!OsConstants.S_ISREG(fdStat.st_mode) || fdStat.st_uid != Process.myUid()) {
                atomicFile.failWrite(stream)
                out = null
                Log.w(TAG, "Opened destination fd failed regular-file/UID check for $outputFile")
                return Outcome.Failure(R.string.error_unsafe_path)
            }

            if (isDefaultChoice) {
                if (colors) {
                    stream.write(StyleMatcher.DEFAULT_COLOR_MARKER_BYTES)
                }
                // Default font intentionally leaves an empty font.ttf marker file.
            } else if (colors) {
                stream.write(validatedColorBytes ?: throw IOException("Missing validated theme bytes"))
            } else {
                val source = openSource()
                if (source == null) {
                    atomicFile.failWrite(stream)
                    out = null
                    return Outcome.Failure(R.string.error_import_failed)
                }
                val fontResult = source.use { input -> FontValidator.validateAndCopy(input, stream) }
                if (fontResult is FontValidator.ValidationResult.Invalid) {
                    Log.w(TAG, "Rejected font content: ${fontResult.reason}")
                    atomicFile.failWrite(stream)
                    out = null
                    return Outcome.Failure(R.string.error_invalid_font)
                }
            }
            stream.flush()
            atomicFile.finishWrite(stream)
            out = null

            // Verify post-write target is still a regular non-symlink file with owner-only 0600 permissions.
            if (isSymbolicLink(recheck.destinationFile) ||
                !enforceAndVerifyOwnerOnlyMode(recheck.destinationFile, SignatureTrustPolicy.MODE_OWNER_FILE)
            ) {
                Log.w(TAG, "Post-write permission/type verification failed for $outputFile")
                return Outcome.Failure(R.string.error_permission_failed)
            }

            // Scope reload broadcast explicitly to the official Termux package.
            val actionReload = AssetPathValidator.ACTION_RELOAD_STYLE
            val executeIntent = Intent(actionReload)
                .setPackage(AssetPathValidator.TERMUX_PACKAGE)
                .putExtra(actionReload, if (colors) "colors" else "font")
            appContext.sendBroadcast(executeIntent)
            return Outcome.Success
        } catch (e: Exception) {
            if (out != null) {
                atomicFile.failWrite(out)
            }
            Log.w(TAG, "Failed to write $outputFile", e)
            return Outcome.Failure(R.string.error_write_failed)
        }
    }

    private fun readRegularFileDigest(file: File, maxBytes: Long): Pair<String, Long>? {
        return try {
            val stat = Os.lstat(file.path)
            if (!OsConstants.S_ISREG(stat.st_mode) || stat.st_uid != Process.myUid()) {
                return null
            }
            if (stat.st_size > maxBytes) {
                return null
            }
            FileInputStream(file).use { input ->
                val fdStat = Os.fstat(input.fd)
                if (!OsConstants.S_ISREG(fdStat.st_mode) || fdStat.st_uid != Process.myUid()) {
                    return null
                }
                val hash = StyleMatcher.computeBoundedSha256(input, maxBytes) ?: return null
                Pair(hash, fdStat.st_size)
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Verifies Termux is installed, shares our Linux UID (sharedUserId), passes Android's
     * signature match check, and matches signing certificate SHA-256 digests in constant time.
     */
    private fun verifyTermuxTrust(pm: PackageManager, myPackageName: String): Boolean {
        val termuxInfo = pm.getPackageInfo(AssetPathValidator.TERMUX_PACKAGE, 0)
        val termuxUid = termuxInfo.applicationInfo?.uid ?: return false
        val checkResult = pm.checkSignatures(myPackageName, AssetPathValidator.TERMUX_PACKAGE)
        val myCerts = getSigningCertDigests(pm, myPackageName)
        val termuxCerts = getSigningCertDigests(pm, AssetPathValidator.TERMUX_PACKAGE)

        val trusted = SignatureTrustPolicy.isTrustedPeer(
            myUid = Process.myUid(),
            peerUid = termuxUid,
            signaturesMatchPlatform = (checkResult == PackageManager.SIGNATURE_MATCH),
            myActiveDigests = myCerts.first,
            peerActiveDigests = termuxCerts.first,
            peerHistoryDigests = termuxCerts.second
        )
        if (!trusted) {
            Log.w(TAG, "Trust verification failed for ${AssetPathValidator.TERMUX_PACKAGE}")
        }
        return trusted
    }

    @Suppress("DEPRECATION")
    private fun getSigningCertDigests(pm: PackageManager, pkg: String): Pair<List<ByteArray>, List<ByteArray>> {
        val md = MessageDigest.getInstance("SHA-256")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val signingInfo = info.signingInfo ?: return Pair(emptyList(), emptyList())
            val active = signingInfo.apkContentsSigners.orEmpty().map { sig -> md.digest(sig.toByteArray()) }
            val history = if (!signingInfo.hasMultipleSigners()) {
                signingInfo.signingCertificateHistory.orEmpty().map { sig -> md.digest(sig.toByteArray()) }
            } else {
                emptyList()
            }
            return Pair(active, history)
        }
        val legacy = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            .signatures.orEmpty().map { sig -> md.digest(sig.toByteArray()) }
        return Pair(legacy, emptyList())
    }

    private fun enforceAndVerifyOwnerOnlyMode(file: File, expectedMode: Int): Boolean {
        return try {
            Os.chmod(file.path, expectedMode)
            val stat = Os.lstat(file.path)
            if (OsConstants.S_ISLNK(stat.st_mode)) {
                Log.w(TAG, "Refused symlink during permission verification")
                return false
            }
            if (stat.st_uid != Process.myUid()) {
                Log.w(TAG, "Unexpected UID during permission verification")
                return false
            }
            val expectedTypeOk = if (expectedMode == SignatureTrustPolicy.MODE_OWNER_DIR) {
                OsConstants.S_ISDIR(stat.st_mode)
            } else {
                OsConstants.S_ISREG(stat.st_mode)
            }
            expectedTypeOk && SignatureTrustPolicy.hasExpectedOwnerOnlyMode(stat.st_mode, expectedMode)
        } catch (e: ErrnoException) {
            Log.w(TAG, "Failed to enforce/verify POSIX permissions", e)
            false
        } catch (e: Exception) {
            Log.w(TAG, "Unexpected error enforcing permissions", e)
            false
        }
    }

    fun isSymbolicLink(file: File): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                java.nio.file.Files.isSymbolicLink(file.toPath())
            } else {
                val stat = Os.lstat(file.path)
                OsConstants.S_ISLNK(stat.st_mode)
            }
        } catch (e: ErrnoException) {
            // Only ENOENT means the path does not exist yet; fail closed on other errors.
            e.errno != OsConstants.ENOENT
        } catch (e: Exception) {
            true
        }
    }
}
