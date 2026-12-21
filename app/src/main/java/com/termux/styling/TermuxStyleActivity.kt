package com.termux.styling

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.text.SpannableString
import android.text.method.LinkMovementMethod
import android.text.util.Linkify
import android.util.AtomicFile
import android.util.Log
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import com.termux.styling.security.AssetPathValidator
import com.termux.styling.security.FontValidator
import com.termux.styling.security.ThemeValidator
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

const val DEFAULT_FILENAME = "Default"
private const val TAG = "termux"

fun capitalize(str: String): String {
    var lastWhitespace = true
    val chars = str.toCharArray()
    for (i in chars.indices) {
        if (Character.isLetter(chars[i])) {
            if (lastWhitespace) chars[i] = Character.toUpperCase(chars[i])
            lastWhitespace = false
        } else {
            lastWhitespace = Character.isWhitespace(chars[i])
        }
    }
    return String(chars)
}

class TermuxStyleActivity : Activity() {

    internal class Selectable(val fileName: String) {
        val displayName: String

        init {
            var name = fileName.replace('-', ' ')
            val dotIndex = name.lastIndexOf('.')
            if (dotIndex != -1) name = name.substring(0, dotIndex)

            this.displayName = capitalize(name)
        }

        override fun toString(): String {
            return displayName
        }
    }

    private val colorAllowlist = HashSet<String>()
    private val fontAllowlist = HashSet<String>()
    private val isWriting = AtomicBoolean(false)
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private var activeDialog: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Incoming intent extras are intentionally ignored to keep the attack surface minimal.
        // Avoid dim behind:
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_DIM_BEHIND)
        setContentView(R.layout.layout)

        val colorSpinner = findViewById<Button>(R.id.color_spinner)
        val fontSpinner = findViewById<Button>(R.id.font_spinner)

        val colorAdapter = ArrayAdapter<Selectable>(this, android.R.layout.simple_spinner_dropdown_item)
        val fontAdapter = ArrayAdapter<Selectable>(this, android.R.layout.simple_spinner_dropdown_item)

        colorSpinner.setOnClickListener {
            showPickerDialog(colorAdapter, true)
        }

        fontSpinner.setOnClickListener {
            showPickerDialog(fontAdapter, false)
        }

        val colorList = loadValidatedAssetList(AssetPathValidator.FOLDER_COLORS, ".properties", colorAllowlist)
        val fontList = loadValidatedAssetList(AssetPathValidator.FOLDER_FONTS, ".ttf", fontAllowlist)

        colorAdapter.addAll(colorList)
        fontAdapter.addAll(fontList)
    }

    override fun onDestroy() {
        activeDialog?.dismiss()
        activeDialog = null
        ioExecutor.shutdown()
        super.onDestroy()
    }

    private fun showPickerDialog(adapter: ArrayAdapter<Selectable>, colors: Boolean) {
        if (isFinishing || isDestroyed) return
        activeDialog?.dismiss()

        val dialog = AlertDialog.Builder(this@TermuxStyleActivity)
            .setAdapter(adapter) { _, which ->
                if (which in 0 until adapter.count) {
                    copyFile(adapter.getItem(which), colors)
                }
            }
            .create()

        dialog.setOnShowListener {
            dialog.listView?.setOnItemLongClickListener { _, _, position, _ ->
                if (position in 0 until adapter.count) {
                    val selected = adapter.getItem(position)
                    if (selected != null) {
                        showLicense(selected, colors)
                    }
                }
                true
            }
        }
        dialog.setOnDismissListener {
            if (activeDialog === dialog) activeDialog = null
        }

        activeDialog = dialog
        dialog.show()
    }

    private fun loadValidatedAssetList(
        folder: String,
        extension: String,
        allowlistOut: MutableSet<String>
    ): List<Selectable> {
        val items = ArrayList<Selectable>()
        items.add(Selectable(DEFAULT_FILENAME))
        allowlistOut.clear()

        if (!AssetPathValidator.isAllowedFolder(folder)) {
            return items
        }

        val entries = try {
            assets.list(folder).orEmpty()
        } catch (e: IOException) {
            Log.w(TAG, "Failed to list assets in $folder", e)
            return items
        }

        entries
            .filter { AssetPathValidator.isValidAssetFileName(it, extension) }
            .sorted()
            .forEach { fileName ->
                allowlistOut.add(fileName)
                items.add(Selectable(fileName))
            }

        return items
    }

    private fun showLicense(currentSelectable: Selectable, colors: Boolean) {
        if (isFinishing || isDestroyed) return
        if (currentSelectable.fileName == DEFAULT_FILENAME) return

        val assetsFolder = if (colors) AssetPathValidator.FOLDER_COLORS else AssetPathValidator.FOLDER_FONTS
        val allowlist = if (colors) colorAllowlist else fontAllowlist
        val expectedExt = if (colors) ".properties" else ".ttf"

        if (!AssetPathValidator.isValidAssetFileName(currentSelectable.fileName, expectedExt, allowlist)) {
            return
        }

        val licensePath = AssetPathValidator.safeLicenseAssetPath(assetsFolder, currentSelectable.fileName)
            ?: return

        val licenseText = try {
            assets.open(licensePath).use { input ->
                AssetPathValidator.readBoundedUtf8(input, AssetPathValidator.MAX_LICENSE_BYTES)
            }
        } catch (e: IOException) {
            // License file is optional for bundled themes/fonts.
            return
        } ?: run {
            Log.w(TAG, "Rejected invalid or oversized license file: $licensePath")
            return
        }

        if (isFinishing || isDestroyed) return

        val license = SpannableString(licenseText)
        Linkify.addLinks(license, Linkify.WEB_URLS)

        val dialog = AlertDialog.Builder(this)
            .setTitle(currentSelectable.displayName)
            .setMessage(license)
            .setPositiveButton(android.R.string.ok, null)
            .show()

        (dialog.findViewById<android.view.View>(android.R.id.message) as? TextView)?.movementMethod =
            LinkMovementMethod.getInstance()
    }

    private fun copyFile(currentSelectable: Selectable?, colors: Boolean) {
        if (currentSelectable == null) {
            showErrorToast(R.string.error_invalid_selection)
            return
        }

        val assetsFolder = if (colors) AssetPathValidator.FOLDER_COLORS else AssetPathValidator.FOLDER_FONTS
        val expectedExt = if (colors) ".properties" else ".ttf"
        val allowlist = if (colors) colorAllowlist else fontAllowlist
        val outputFile = if (colors) AssetPathValidator.OUTPUT_COLORS else AssetPathValidator.OUTPUT_FONT
        val selectedFileName = currentSelectable.fileName
        val isDefaultChoice = selectedFileName == DEFAULT_FILENAME

        if (!isDefaultChoice) {
            if (!AssetPathValidator.isValidAssetFileName(selectedFileName, expectedExt, allowlist)) {
                showErrorToast(R.string.error_invalid_selection)
                return
            }
            if (!colors && !FontValidator.hasValidExtension(selectedFileName)) {
                showErrorToast(R.string.error_invalid_font)
                return
            }
        }

        if (!isWriting.compareAndSet(false, true)) {
            showErrorToast(R.string.error_operation_in_progress)
            return
        }

        ioExecutor.execute {
            try {
                installStyleFile(
                    assetsFolder = assetsFolder,
                    selectedFileName = selectedFileName,
                    isDefaultChoice = isDefaultChoice,
                    outputFile = outputFile,
                    colors = colors
                )
            } finally {
                isWriting.set(false)
            }
        }
    }

    private fun installStyleFile(
        assetsFolder: String,
        selectedFileName: String,
        isDefaultChoice: Boolean,
        outputFile: String,
        colors: Boolean
    ) {
        val termuxContext = try {
            // Confirm Termux is installed and shares our signing key before accessing its filesDir.
            packageManager.getPackageInfo(AssetPathValidator.TERMUX_PACKAGE, 0)
            if (packageManager.checkSignatures(packageName, AssetPathValidator.TERMUX_PACKAGE)
                != PackageManager.SIGNATURE_MATCH
            ) {
                Log.w(TAG, "Signature mismatch with ${AssetPathValidator.TERMUX_PACKAGE}")
                showErrorToast(R.string.error_termux_signature_mismatch)
                return
            }
            createPackageContext(AssetPathValidator.TERMUX_PACKAGE, 0)
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "Termux package not found", e)
            showErrorToast(R.string.error_termux_not_found)
            return
        } catch (e: SecurityException) {
            Log.w(TAG, "Security error accessing Termux package context", e)
            showErrorToast(R.string.error_termux_signature_mismatch)
            return
        }

        val destination = AssetPathValidator.resolveSafeDestination(
            filesDir = termuxContext.filesDir,
            outputFileName = outputFile,
            createTermuxDir = true
        )

        val safeDestination = when (destination) {
            is AssetPathValidator.DestinationResult.Safe -> destination
            is AssetPathValidator.DestinationResult.Unsafe -> {
                Log.w(TAG, "Blocked unsafe write destination for $outputFile: ${destination.reason}")
                showErrorToast(R.string.error_unsafe_path)
                return
            }
        }

        // Enforce owner-only permissions on the verified ~/.termux directory.
        safeDestination.termuxDir.setReadable(true, true)
        safeDestination.termuxDir.setWritable(true, true)
        safeDestination.termuxDir.setExecutable(true, true)

        val validatedColorBytes: ByteArray? = if (colors && !isDefaultChoice) {
            val result = try {
                assets.open("$assetsFolder/$selectedFileName").use { input ->
                    ThemeValidator.validateStream(input)
                }
            } catch (e: IOException) {
                Log.w(TAG, "Failed to read theme asset $selectedFileName", e)
                showErrorToast(R.string.error_invalid_theme)
                return
            }
            when (result) {
                is ThemeValidator.ValidationResult.Valid -> result.bytes
                is ThemeValidator.ValidationResult.Invalid -> {
                    Log.w(TAG, "Rejected theme asset $selectedFileName: ${result.reason}")
                    showErrorToast(R.string.error_invalid_theme)
                    return
                }
            }
        } else {
            null
        }

        val atomicFile = AtomicFile(safeDestination.destinationFile)
        var out: FileOutputStream? = null
        try {
            val stream = atomicFile.startWrite()
            out = stream
            if (isDefaultChoice) {
                if (colors) {
                    val comment = "# Using default color theme.".toByteArray(StandardCharsets.UTF_8)
                    stream.write(comment)
                }
                // Default font intentionally leaves an empty font.ttf marker file.
            } else if (colors) {
                stream.write(validatedColorBytes ?: throw IOException("Missing validated theme bytes"))
            } else {
                val fontResult = assets.open("$assetsFolder/$selectedFileName").use { input ->
                    FontValidator.validateAndCopy(input, stream)
                }
                if (fontResult is FontValidator.ValidationResult.Invalid) {
                    Log.w(TAG, "Rejected font asset $selectedFileName: ${fontResult.reason}")
                    atomicFile.failWrite(stream)
                    out = null
                    showErrorToast(R.string.error_invalid_font)
                    return
                }
            }
            atomicFile.finishWrite(stream)
            out = null

            // Restrict written style files to the shared Termux UID.
            safeDestination.destinationFile.setReadable(true, true)
            safeDestination.destinationFile.setWritable(true, true)

            // Scope reload broadcast explicitly to the official Termux package.
            val actionReload = AssetPathValidator.ACTION_RELOAD_STYLE
            val executeIntent = Intent(actionReload)
                .setPackage(AssetPathValidator.TERMUX_PACKAGE)
                .putExtra(actionReload, if (colors) "colors" else "font")
            sendBroadcast(executeIntent)
        } catch (e: Exception) {
            if (out != null) {
                atomicFile.failWrite(out)
            }
            Log.w(TAG, "Failed to write $outputFile", e)
            showErrorToast(R.string.error_write_failed)
        }
    }

    private fun showErrorToast(messageResId: Int) {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val message = getString(R.string.writing_failed) + getString(messageResId)
            Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        }
    }
}
