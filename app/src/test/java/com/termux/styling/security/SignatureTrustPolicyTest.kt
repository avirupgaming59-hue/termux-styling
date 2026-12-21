package com.termux.styling.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SignatureTrustPolicyTest {

    private val certA = ByteArray(32) { 0x11 }
    private val certB = ByteArray(32) { 0x22 }
    private val certC = ByteArray(32) { 0x33 }

    @Test
    fun `multiset digest match is order-independent and duplicate-safe`() {
        assertTrue(SignatureTrustPolicy.digestMultisetsMatch(listOf(certA), listOf(certA.copyOf())))
        assertTrue(SignatureTrustPolicy.digestMultisetsMatch(listOf(certA, certB), listOf(certB, certA)))
        assertFalse(SignatureTrustPolicy.digestMultisetsMatch(listOf(certA, certA), listOf(certA, certB)))
        assertFalse(SignatureTrustPolicy.digestMultisetsMatch(listOf(certA), listOf(certB)))
        assertFalse(SignatureTrustPolicy.digestMultisetsMatch(emptyList(), emptyList()))
        assertFalse(SignatureTrustPolicy.digestMultisetsMatch(listOf(certA), listOf(certA, certB)))
    }

    @Test
    fun `trusted peer verifies uid, platform check, active signers, and valid key rotation`() {
        // Matching single signer
        assertTrue(
            SignatureTrustPolicy.isTrustedPeer(
                myUid = 10123,
                peerUid = 10123,
                signaturesMatchPlatform = true,
                myActiveDigests = listOf(certA),
                peerActiveDigests = listOf(certA.copyOf())
            )
        )

        // Legitimate key rotation lineage (peer rotated A -> B, platform confirmed SIGNATURE_MATCH)
        assertTrue(
            SignatureTrustPolicy.isTrustedPeer(
                myUid = 10123,
                peerUid = 10123,
                signaturesMatchPlatform = true,
                myActiveDigests = listOf(certA),
                peerActiveDigests = listOf(certB),
                peerHistoryDigests = listOf(certA, certB)
            )
        )

        // UID mismatch rejected
        assertFalse(
            SignatureTrustPolicy.isTrustedPeer(
                myUid = 10123,
                peerUid = 10999,
                signaturesMatchPlatform = true,
                myActiveDigests = listOf(certA),
                peerActiveDigests = listOf(certA)
            )
        )

        // Platform signature mismatch rejected even if digests match
        assertFalse(
            SignatureTrustPolicy.isTrustedPeer(
                myUid = 10123,
                peerUid = 10123,
                signaturesMatchPlatform = false,
                myActiveDigests = listOf(certA),
                peerActiveDigests = listOf(certA)
            )
        )

        // Unrelated signer not in history rejected
        assertFalse(
            SignatureTrustPolicy.isTrustedPeer(
                myUid = 10123,
                peerUid = 10123,
                signaturesMatchPlatform = true,
                myActiveDigests = listOf(certC),
                peerActiveDigests = listOf(certB),
                peerHistoryDigests = listOf(certA, certB)
            )
        )
    }

    @Test
    fun `owner-only POSIX mode verification rejects group or world exposure`() {
        val regularFilePrefix = 0x8000 // S_IFREG
        val dirPrefix = 0x4000         // S_IFDIR

        assertTrue(SignatureTrustPolicy.hasExpectedOwnerOnlyMode(dirPrefix or 0x1C0, SignatureTrustPolicy.MODE_OWNER_DIR))   // 0700
        assertFalse(SignatureTrustPolicy.hasExpectedOwnerOnlyMode(dirPrefix or 0x1ED, SignatureTrustPolicy.MODE_OWNER_DIR))  // 0755

        assertTrue(SignatureTrustPolicy.hasExpectedOwnerOnlyMode(regularFilePrefix or 0x180, SignatureTrustPolicy.MODE_OWNER_FILE))  // 0600
        assertFalse(SignatureTrustPolicy.hasExpectedOwnerOnlyMode(regularFilePrefix or 0x1A4, SignatureTrustPolicy.MODE_OWNER_FILE)) // 0644
        assertFalse(SignatureTrustPolicy.hasExpectedOwnerOnlyMode(regularFilePrefix or 0x1B6, SignatureTrustPolicy.MODE_OWNER_FILE)) // 0666
    }
}
