package com.bolyartech

import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.interfaces.Sign
import com.goterl.lazysodium.utils.Key
import javax.inject.Inject

class CryptoSignerLazysodium @Inject constructor(
    private val lazySodium: LazySodium,
    private val secretKey: Key,
) : CryptoSigner {
    override fun sign(message: String): String {
        return lazySodium.cryptoSignDetached(message, secretKey)
    }

    override fun sign(message: ByteArray): ByteArray {
        val signatureBytes = ByteArray(Sign.BYTES)
        lazySodium.cryptoSignDetached(signatureBytes, message, message.size.toLong(), secretKey.asBytes)
        return signatureBytes
    }
}

class CryptoSignerVerifierLazysodium @Inject constructor(
    private val lazySodium: LazySodium,
    secretKey: Key,
    private val publicKey: Key,
) : CryptoSignerVerifier {
    private val signer = CryptoSignerLazysodium(lazySodium, secretKey)

    override fun sign(message: String): String {
        return signer.sign(message)
    }

    override fun sign(message: ByteArray): ByteArray {
        return signer.sign(message)
    }

    override fun verify(message: String, signature: String): Boolean {
        return lazySodium.cryptoSignVerifyDetached(signature, message, publicKey)
    }

    override fun verify(message: ByteArray, signature: ByteArray): Boolean {
        return lazySodium.cryptoSignVerifyDetached(signature, message, message.size, publicKey.asBytes)
    }

    override fun verify(message: String, signature: ByteArray): Boolean {
        val msgB = message.toByteArray()
        return lazySodium.cryptoSignVerifyDetached(signature, msgB, msgB.size, publicKey.asBytes)
    }
}

