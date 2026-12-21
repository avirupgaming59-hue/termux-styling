package com.termux.styling.security

import java.security.MessageDigest

/**
 * Pure-JVM signature and UID trust policy helper for Termux add-on verification.
 */
object SignatureTrustPolicy {

    const val PERMISSION_MASK_RWX = 0x1FF // octal 0777
    const val MODE_OWNER_DIR = 0x1C0      // octal 0700
    const val MODE_OWNER_FILE = 0x180     // octal 0600

    /**
     * Order-independent, duplicate-safe constant-time comparison of SHA-256 certificate digest lists.
     */
    fun digestMultisetsMatch(first: List<ByteArray>, second: List<ByteArray>): Boolean {
        if (first.isEmpty() || second.isEmpty() || first.size != second.size) {
            return false
        }
        val matched = BooleanArray(second.size)
        for (digestA in first) {
            var found = false
            for (j in second.indices) {
                if (!matched[j] && MessageDigest.isEqual(digestA, second[j])) {
                    matched[j] = true
                    found = true
                    break
                }
            }
            if (!found) return false
        }
        return true
    }

    /**
     * Verifies UID match, platform signature match result, and constant-time certificate match.
     * Supports legitimate single-signer Android 9+ key rotation when Android's platform checkSignatures
     * already confirms SIGNATURE_MATCH against the certificate rotation history.
     */
    fun isTrustedPeer(
        myUid: Int,
        peerUid: Int,
        signaturesMatchPlatform: Boolean,
        myActiveDigests: List<ByteArray>,
        peerActiveDigests: List<ByteArray>,
        peerHistoryDigests: List<ByteArray> = emptyList()
    ): Boolean {
        if (myUid != peerUid || !signaturesMatchPlatform) return false
        if (myActiveDigests.isEmpty() || peerActiveDigests.isEmpty()) return false

        if (digestMultisetsMatch(myActiveDigests, peerActiveDigests)) {
            return true
        }

        // Single-signer key rotation fallback: platform already verified proof-of-rotation via checkSignatures().
        if (myActiveDigests.size == 1 && peerActiveDigests.size == 1 && peerHistoryDigests.isNotEmpty()) {
            val myCert = myActiveDigests[0]
            return peerHistoryDigests.any { hist -> MessageDigest.isEqual(myCert, hist) }
        }
        return false
    }

    fun hasExpectedOwnerOnlyMode(stMode: Int, expectedMode: Int): Boolean {
        return (stMode and PERMISSION_MASK_RWX) == expectedMode
    }
}
