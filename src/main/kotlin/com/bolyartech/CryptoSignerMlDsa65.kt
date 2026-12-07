package com.bolyartech

import java.security.GeneralSecurityException
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.util.*
import javax.inject.Inject

private const val ML_DSA_65 = "ML-DSA-65"

private fun signMlDsa65(secretKey: PrivateKey, message: String): String {
    return HexFormat.of().formatHex(signMlDsa65(secretKey, message.toByteArray()))
}

private fun signMlDsa65(secretKey: PrivateKey, message: ByteArray): ByteArray {
    val sig = Signature.getInstance(ML_DSA_65)
    sig.initSign(secretKey)
    sig.update(message)
    return sig.sign()
}

private fun verifyMlDsa65(publicKey: PublicKey, message: ByteArray, signature: ByteArray): Boolean {
    return try {
        val sig = Signature.getInstance(ML_DSA_65)
        sig.initVerify(publicKey)
        sig.update(message)
        sig.verify(signature)
    } catch (_: GeneralSecurityException) {
        false
    }
}

private fun hexToBytesOrNull(hex: String): ByteArray? {
    return try {
        HexFormat.of().parseHex(hex)
    } catch (_: IllegalArgumentException) {
        null
    }
}


class CryptoSignerMlDsa65 @Inject constructor(
    private val secretKey: PrivateKey,
    private val keyIndex: Int,
) : CryptoSigner {
    override fun sign(message: String): String {
        return signMlDsa65(secretKey, message)
    }

    override fun sign(message: ByteArray): ByteArray {
        TODO("Not yet implemented")
    }
}


class CryptoSignerVerifierMlDsa65 @Inject constructor(
    private val secretKey: PrivateKey,
    private val publicKey: PublicKey,
) : CryptoSignerVerifier {
    override fun sign(message: String): String {
        return signMlDsa65(secretKey, message)
    }

    override fun sign(message: ByteArray): ByteArray {
        return signMlDsa65(secretKey, message)
    }

    override fun verify(message: String, signature: String): Boolean {
        val sigB = hexToBytesOrNull(signature) ?: return false
        return verifyMlDsa65(publicKey, message.toByteArray(), sigB)
    }

    override fun verify(message: ByteArray, signature: ByteArray): Boolean {
        return verifyMlDsa65(publicKey, message, signature)
    }

    override fun verify(message: String, signature: ByteArray): Boolean {
        return verifyMlDsa65(publicKey, message.toByteArray(), signature)
    }
}
