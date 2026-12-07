package com.bolyartech

interface CryptoVerifier {
    fun verify(message: String, signature: String): Boolean
    fun verify(message: ByteArray, signature: ByteArray): Boolean
    fun verify(message: String, signature: ByteArray): Boolean
}

interface CryptoSigner {
    fun sign(message: String): String
    fun sign(message: ByteArray): ByteArray
}

interface CryptoSignerVerifier : CryptoSigner, CryptoVerifier
