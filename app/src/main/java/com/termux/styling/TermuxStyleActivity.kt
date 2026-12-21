package com.termux.styling

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.SpannableString
import android.text.method.LinkMovementMethod
import android.text.style.URLSpan
import android.text.util.Linkify
import android.util.Log
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import com.termux.styling.security.AssetPathValidator
import com.termux.styling.security.FontValidator
import java.io.IOException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

const val DEFAULT_FILENAME = "Default"
private const val TAG = "termux"
private const val REQ_IMPORT_COLOR = 1001
private const val REQ_IMPORT_FONT = 1002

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

    internal class Selectable(val fileName: String, var isActive: Boolean = false) {
        val displayName: String

        init {
            var name = fileName.replace('-', ' ')
            val dotIndex = name.lastIndexOf('.')
            if (dotIndex != -1) name = name.substring(0, dotIndex)

            this.displayName = capitalize(name)
        }

        override fun toString(): String {
            return StyleMatcher.formatPickerLabel(displayName, isActive)
        }
    }

    private val colorAllowlist = HashSet<String>()
    private val fontAllowlist = HashSet<String>()
    private val isWriting = AtomicBoolean(false)
    private val isDestroyedFlag = AtomicBoolean(false)
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "termux-style-io").apply { isDaemon = true }
    }
    private var activeColorFile: String? = null
    private var activeFontFile: String? = null
    private var activeDialog: AlertDialog? = null
    private var activeLicenseDialog: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Incoming intent extras are intentionally ignored to keep the attack surface minimal.
        // Avoid dim behind and block touches obscured by overlay windows (tapjacking defense):
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_DIM_BEHIND)
        window.decorView.filterTouchesWhenObscured = true
        setContentView(R.layout.layout)

        val colorSpinner = findViewById<Button>(R.id.color_spinner)
        val fontSpinner = findViewById<Button>(R.id.font_spinner)
        colorSpinner.filterTouchesWhenObscured = true
        fontSpinner.filterTouchesWhenObscured = true

        val colorAdapter = ArrayAdapter<Selectable>(this, android.R.layout.simple_spinner_dropdown_item)
        val fontAdapter = ArrayAdapter<Selectable>(this, android.R.layout.simple_spinner_dropdown_item)

        colorSpinner.setOnClickListener {
            showPickerDialog(colorAdapter, true)
        }

        fontSpinner.setOnClickListener {
            showPickerDialog(fontAdapter, false)
        }

        val colorList = loadValidatedAssetList(AssetPathValidator.FOLDER_COLORS, setOf(".properties"), colorAllowlist)
        val fontList = loadValidatedAssetList(AssetPathValidator.FOLDER_FONTS, FontValidator.SUPPORTED_EXTENSIONS, fontAllowlist)

        colorAdapter.addAll(colorList)
        fontAdapter.addAll(fontList)

        refreshActiveStyleIndicators(colorAdapter, fontAdapter)
    }

    override fun onDestroy() {
        isDestroyedFlag.set(true)
        activeLicenseDialog?.dismiss()
        activeLicenseDialog = null
        activeDialog?.dismiss()
        activeDialog = null
        ioExecutor.shutdown()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        val colors = when (requestCode) {
            REQ_IMPORT_COLOR -> true
            REQ_IMPORT_FONT -> false
            else -> return
        }
        val uri: Uri = data?.data ?: return
        if (uri.scheme != "content") {
            showErrorToast(R.string.error_import_failed)
            return
        }
        importCustomStyle(uri, colors)
    }

    private fun refreshActiveStyleIndicators(
        colorAdapter: ArrayAdapter<Selectable>,
        fontAdapter: ArrayAdapter<Selectable>
    ) {
        val appContext = applicationContext
        val myPackageName = packageName
        val colorNames = colorAllowlist.toList()
        val fontNames = fontAllowlist.toList()

        try {
            ioExecutor.execute {
                val matchedColor = StyleInstaller.detectActiveStyle(
                    appContext = appContext,
                    myPackageName = myPackageName,
                    assetsFolder = AssetPathValidator.FOLDER_COLORS,
                    candidateFiles = colorNames,
                    colors = true
                )
                val matchedFont = StyleInstaller.detectActiveStyle(
                    appContext = appContext,
                    myPackageName = myPackageName,
                    assetsFolder = AssetPathValidator.FOLDER_FONTS,
                    candidateFiles = fontNames,
                    colors = false
                )
                runOnUiThread {
                    if (isActivityGone()) return@runOnUiThread
                    activeColorFile = matchedColor
                    activeFontFile = matchedFont
                    applyActiveSelection(colorAdapter, matchedColor)
                    applyActiveSelection(fontAdapter, matchedFont)
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Skipped active style detection because executor is shutting down")
        }
    }

    private fun applyActiveSelection(adapter: ArrayAdapter<Selectable>, activeFileName: String?) {
        for (i in 0 until adapter.count) {
            val item = adapter.getItem(i) ?: continue
            item.isActive = (activeFileName != null && item.fileName == activeFileName)
        }
        adapter.notifyDataSetChanged()
    }

    private fun showPickerDialog(adapter: ArrayAdapter<Selectable>, colors: Boolean) {
        if (isActivityGone()) return
        activeDialog?.dismiss()

        val activeName = if (colors) activeColorFile else activeFontFile
        applyActiveSelection(adapter, activeName)

        val importLabel = if (colors) R.string.import_custom_color else R.string.import_custom_font
        val dialog = AlertDialog.Builder(this@TermuxStyleActivity)
            .setAdapter(adapter) { _, which ->
                if (which in 0 until adapter.count) {
                    copyFile(adapter, adapter.getItem(which), colors)
                }
            }
            .setNeutralButton(importLabel) { _, _ ->
                launchCustomImportPicker(colors)
            }
            .create()

        dialog.setOnShowListener {
            dialog.window?.decorView?.filterTouchesWhenObscured = true
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL)?.filterTouchesWhenObscured = true
            dialog.listView?.let { listView ->
                listView.filterTouchesWhenObscured = true
                listView.setOnItemLongClickListener { _, _, position, _ ->
                    if (position in 0 until adapter.count) {
                        val selected = adapter.getItem(position)
                        if (selected != null) {
                            showLicense(selected, colors)
                        }
                    }
                    true
                }
            }
        }
        dialog.setOnDismissListener {
            if (activeDialog === dialog) activeDialog = null
        }

        activeDialog = dialog
        dialog.show()
    }

    @Suppress("DEPRECATION")
    private fun launchCustomImportPicker(colors: Boolean) {
        if (isActivityGone()) return
        // Zero-permission Storage Access Framework picker (available since API 19).
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            if (!colors) {
                putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    arrayOf("font/ttf", "font/otf", "application/x-font-ttf", "application/x-font-opentype", "application/octet-stream")
                )
            } else {
                putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    arrayOf("text/plain", "text/x-java-properties", "application/octet-stream")
                )
            }
        }
        try {
            startActivityForResult(intent, if (colors) REQ_IMPORT_COLOR else REQ_IMPORT_FONT)
        } catch (e: ActivityNotFoundException) {
            Log.w(TAG, "No document picker available for custom style import", e)
            showErrorToast(R.string.error_import_unavailable)
        }
    }

    private fun importCustomStyle(uri: Uri, colors: Boolean) {
        if (!isWriting.compareAndSet(false, true)) {
            showErrorToast(R.string.error_operation_in_progress)
            return
        }

        val appContext = applicationContext
        val myPackageName = packageName
        try {
            ioExecutor.execute {
                val outcome = try {
                    StyleInstaller.installImportedStream(
                        appContext = appContext,
                        myPackageName = myPackageName,
                        colors = colors,
                        openSource = { appContext.contentResolver.openInputStream(uri) }
                    )
                } finally {
                    isWriting.set(false)
                }
                runOnUiThread {
                    if (isActivityGone()) return@runOnUiThread
                    when (outcome) {
                        is StyleInstaller.Outcome.Success -> {
                            if (colors) activeColorFile = null else activeFontFile = null
                            val msgRes = if (colors) R.string.style_imported_color else R.string.style_imported_font
                            Toast.makeText(this, msgRes, Toast.LENGTH_SHORT).show()
                        }
                        is StyleInstaller.Outcome.Failure -> showErrorToast(outcome.messageResId)
                    }
                }
            }
        } catch (e: RejectedExecutionException) {
            isWriting.set(false)
            Log.w(TAG, "Skipped custom style import because executor is shutting down")
        }
    }

    private fun loadValidatedAssetList(
        folder: String,
        extensions: Set<String>,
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
            .filter { AssetPathValidator.isValidAssetFileName(it, extensions) }
            .sorted()
            .forEach { fileName ->
                allowlistOut.add(fileName)
                items.add(Selectable(fileName))
            }

        return items
    }

    private fun showLicense(currentSelectable: Selectable, colors: Boolean) {
        if (isActivityGone()) return
        if (currentSelectable.fileName == DEFAULT_FILENAME) return

        val assetsFolder = if (colors) AssetPathValidator.FOLDER_COLORS else AssetPathValidator.FOLDER_FONTS
        val allowlist = if (colors) colorAllowlist else fontAllowlist
        val expectedExts = if (colors) setOf(".properties") else FontValidator.SUPPORTED_EXTENSIONS

        if (!AssetPathValidator.isValidAssetFileName(currentSelectable.fileName, expectedExts, allowlist)) {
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

        if (isActivityGone()) return
        activeLicenseDialog?.dismiss()

        val license = sanitizeLicenseLinks(SpannableString(licenseText))

        val dialog = AlertDialog.Builder(this)
            .setTitle(currentSelectable.displayName)
            .setMessage(license)
            .setPositiveButton(android.R.string.ok, null)
            .create()

        dialog.setOnShowListener {
            dialog.window?.decorView?.filterTouchesWhenObscured = true
            (dialog.findViewById<View>(android.R.id.message) as? TextView)?.apply {
                filterTouchesWhenObscured = true
                movementMethod = LinkMovementMethod.getInstance()
            }
        }
        dialog.setOnDismissListener {
            if (activeLicenseDialog === dialog) activeLicenseDialog = null
        }

        activeLicenseDialog = dialog
        dialog.show()
    }

    /**
     * Converts license text links so only validated HTTPS domain links on port 443 remain clickable,
     * preventing insecure HTTP or unexpected URI scheme launches.
     */
    private fun sanitizeLicenseLinks(spannable: SpannableString): SpannableString {
        Linkify.addLinks(spannable, Linkify.WEB_URLS)
        val spans = spannable.getSpans(0, spannable.length, URLSpan::class.java)
        for (span in spans) {
            val start = spannable.getSpanStart(span)
            val end = spannable.getSpanEnd(span)
            val flags = spannable.getSpanFlags(span)
            spannable.removeSpan(span)

            if (AssetPathValidator.isSafeHttpsUrl(span.url)) {
                val safeUrl = span.url
                spannable.setSpan(object : URLSpan(safeUrl) {
                    override fun onClick(widget: View) {
                        if (!AssetPathValidator.isSafeHttpsUrl(safeUrl)) return
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl))
                            .addCategory(Intent.CATEGORY_BROWSABLE)
                        try {
                            widget.context.startActivity(intent)
                        } catch (e: ActivityNotFoundException) {
                            Log.w(TAG, "No browser available to open license URL")
                        }
                    }
                }, start, end, flags)
            }
        }
        return spannable
    }

    private fun copyFile(
        adapter: ArrayAdapter<Selectable>,
        currentSelectable: Selectable?,
        colors: Boolean
    ) {
        if (isActivityGone()) return
        if (currentSelectable == null) {
            showErrorToast(R.string.error_invalid_selection)
            return
        }

        val assetsFolder = if (colors) AssetPathValidator.FOLDER_COLORS else AssetPathValidator.FOLDER_FONTS
        val expectedExts = if (colors) setOf(".properties") else FontValidator.SUPPORTED_EXTENSIONS
        val allowlist = if (colors) colorAllowlist else fontAllowlist
        val selectedFileName = currentSelectable.fileName
        val isDefaultChoice = selectedFileName == DEFAULT_FILENAME

        if (!isDefaultChoice) {
            if (!AssetPathValidator.isValidAssetFileName(selectedFileName, expectedExts, allowlist)) {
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

        val appContext = applicationContext
        val myPackageName = packageName
        try {
            ioExecutor.execute {
                val outcome = try {
                    StyleInstaller.installBundledAsset(
                        appContext = appContext,
                        myPackageName = myPackageName,
                        assetsFolder = assetsFolder,
                        selectedFileName = selectedFileName,
                        isDefaultChoice = isDefaultChoice,
                        colors = colors
                    )
                } finally {
                    isWriting.set(false)
                }
                runOnUiThread {
                    if (isActivityGone()) return@runOnUiThread
                    when (outcome) {
                        is StyleInstaller.Outcome.Success -> {
                            if (colors) {
                                activeColorFile = selectedFileName
                            } else {
                                activeFontFile = selectedFileName
                            }
                            applyActiveSelection(adapter, selectedFileName)
                        }
                        is StyleInstaller.Outcome.Failure -> showErrorToast(outcome.messageResId)
                    }
                }
            }
        } catch (e: RejectedExecutionException) {
            isWriting.set(false)
            Log.w(TAG, "Skipped style update because executor is shutting down")
        }
    }

    private fun isActivityGone(): Boolean {
        return isDestroyedFlag.get() || isFinishing || isDestroyed
    }

    private fun showErrorToast(messageResId: Int) {
        if (isDestroyedFlag.get()) return
        runOnUiThread {
            if (isActivityGone()) return@runOnUiThread
            val message = getString(R.string.writing_failed) + getString(messageResId)
            Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        }
    }
}
