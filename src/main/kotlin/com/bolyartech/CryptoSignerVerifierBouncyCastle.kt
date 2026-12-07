package com.bolyartech

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.GeneralSecurityException
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.util.*
import javax.inject.Inject

private const val ML_DSA_65 = "ML-DSA-65"
private val bcProvider = BouncyCastleProvider()

class CryptoSignerBouncyCastle @Inject constructor(
    private val secretKey: PrivateKey,
) : CryptoSigner {
    override fun sign(message: String): String {
        return HexFormat.of().formatHex(sign(message.toByteArray()))
    }

    override fun sign(message: ByteArray): ByteArray {
        val sig = Signature.getInstance(ML_DSA_65, bcProvider)
        sig.initSign(secretKey)
        sig.update(message)
        return sig.sign()
    }
}

class CryptoSignerVerifierBouncyCastle @Inject constructor(
    secretKey: PrivateKey,
    private val publicKey: PublicKey,
) : CryptoSignerVerifier {
    private val signer = CryptoSignerBouncyCastle(secretKey)

    override fun sign(message: String): String = signer.sign(message)

    override fun sign(message: ByteArray): ByteArray = signer.sign(message)

    override fun verify(message: String, signature: String): Boolean {
        val sigB = try {
            HexFormat.of().parseHex(signature)
        } catch (_: IllegalArgumentException) {
            return false
        }
        return verify(message.toByteArray(), sigB)
    }

    override fun verify(message: ByteArray, signature: ByteArray): Boolean {
        return try {
            val sig = Signature.getInstance(ML_DSA_65, bcProvider)
            sig.initVerify(publicKey)
            sig.update(message)
            sig.verify(signature)
        } catch (_: GeneralSecurityException) {
            false
        }
    }

    override fun verify(message: String, signature: ByteArray): Boolean {
        return verify(message.toByteArray(), signature)
    }
}
