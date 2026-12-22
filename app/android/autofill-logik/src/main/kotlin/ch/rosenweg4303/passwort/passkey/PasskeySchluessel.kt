// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec

/**
 * Schluessel eines Passkeys: Erzeugen, Signieren, oeffentlicher Schluessel als COSE.
 *
 * Nur Bausteine des Systems (JCA): ES256 = ECDSA mit P-256 und SHA-256 (Signatur DER-kodiert,
 * wie WebAuthn es verlangt), EdDSA = Ed25519 (Signatur 64 Byte roh). Der private Schluessel geht
 * als PKCS#8 (DER) an die App und liegt dort nur verschluesselt im Eintrag.
 */
object PasskeySchluessel {
    const val ES256 = -7
    const val EDDSA = -8

    class Paar(val alg: Int, val pkcs8: ByteArray, val cose: ByteArray, val spki: ByteArray)

    /** Kann dieses System Ed25519 (JCA)? Android erst ab neueren Fassungen von Conscrypt. */
    val ed25519Moeglich: Boolean by lazy {
        try {
            KeyPairGenerator.getInstance("Ed25519")
            Signature.getInstance("Ed25519")
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Algorithmus fuer einen neuen Passkey: ES256, wenn die Seite ihn nimmt (oder nichts angibt –
     * dann gilt nach WebAuthn ES256/RS256), sonst EdDSA, wenn moeglich; sonst null.
     */
    fun algorithmusWaehlen(angeboten: List<Int>, edMoeglich: Boolean = ed25519Moeglich): Int? = when {
        angeboten.isEmpty() || ES256 in angeboten -> ES256
        EDDSA in angeboten && edMoeglich -> EDDSA
        else -> null
    }

    fun erzeugen(alg: Int, zufall: SecureRandom = SecureRandom()): Paar = when (alg) {
        ES256 -> {
            val g = KeyPairGenerator.getInstance("EC")
            g.initialize(ECGenParameterSpec("secp256r1"), zufall)
            val p = g.generateKeyPair()
            Paar(ES256, p.private.encoded, coseEs256(p.public as ECPublicKey), p.public.encoded)
        }
        EDDSA -> {
            val g = KeyPairGenerator.getInstance("Ed25519")
            g.initialize(255, zufall)
            val p = g.generateKeyPair()
            Paar(EDDSA, p.private.encoded, coseEd25519(p.public.encoded), p.public.encoded)
        }
        else -> throw IllegalArgumentException("Algorithmus $alg nicht unterstuetzt")
    }

    fun signieren(alg: Int, pkcs8: ByteArray, daten: ByteArray): ByteArray {
        val (kf, sig) = when (alg) {
            ES256 -> "EC" to "SHA256withECDSA"
            EDDSA -> "Ed25519" to "Ed25519"
            else -> throw IllegalArgumentException("Algorithmus $alg nicht unterstuetzt")
        }
        val schluessel = KeyFactory.getInstance(kf).generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        return Signature.getInstance(sig).run {
            initSign(schluessel)
            update(daten)
            sign()
        }
    }

    /** COSE_Key EC2 (RFC 9053): kty 2, alg -7, crv 1 (P-256), x und y je 32 Byte. */
    fun coseEs256(pub: ECPublicKey): ByteArray = Cbor.kodieren(
        mapOf(1 to 2, 3 to ES256, -1 to 1, -2 to feste32(pub.w.affineX), -3 to feste32(pub.w.affineY)),
    )

    /** COSE_Key OKP: kty 1, alg -8, crv 6 (Ed25519), x = 32 Byte (das Ende des SubjectPublicKeyInfo). */
    fun coseEd25519(spki: ByteArray): ByteArray {
        require(spki.size == 44) { "Ed25519-Schluessel unerwartet" }
        return Cbor.kodieren(mapOf(1 to 1, 3 to EDDSA, -1 to 6, -2 to spki.copyOfRange(12, 44)))
    }

    private fun feste32(n: BigInteger): ByteArray {
        val b = n.toByteArray()
        return when {
            b.size == 32 -> b
            b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
            else -> ByteArray(32 - b.size) + b
        }
    }
}
