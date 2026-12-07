package com.bolyartech

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.utils.LibraryLoader
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security

const val ITERATIONS = 10_000
const val RUNS = 10

data class BenchmarkResult(val signMs: Long, val verifyMs: Long)

class AlgoStats(val name: String) {
    val results = mutableListOf<BenchmarkResult>()
    val avgSignMs: Double get() = results.map { it.signMs }.average()
    val avgVerifyMs: Double get() = results.map { it.verifyMs }.average()
}

fun main() {
    val rng = SecureRandom()
    val msg = ByteArray(256)
    rng.nextBytes(msg)

    val stats = listOf(
        AlgoStats("Java 24 native ML-DSA-65"),
        AlgoStats("BouncyCastle ML-DSA-65"),
        AlgoStats("LazySodium"),
    )
    val tests = listOf(::testJava24MlDsa65, ::testBouncyCastleMlDsa65, ::testLazySodium)

    repeat(RUNS) { run ->
        println("Run ${run + 1}/$RUNS")
        stats.forEachIndexed { i, s -> s.results.add(tests[i](msg)) }
    }

    println("algorithm,run,sign_ms,verify_ms")
    stats.forEach { s ->
        s.results.forEachIndexed { i, r -> println("${s.name},${i + 1},${r.signMs},${r.verifyMs}") }
    }
    println()
    println("algorithm,avg_sign_ms,avg_verify_ms")
    stats.forEach { println("${it.name},%.2f,%.2f".format(java.util.Locale.ROOT, it.avgSignMs, it.avgVerifyMs)) }
}

private fun benchmark(sv: CryptoSignerVerifier, msg: ByteArray): BenchmarkResult {
    var start = System.currentTimeMillis()
    repeat(ITERATIONS) {
        sv.sign(msg)
    }
    val signMs = System.currentTimeMillis() - start

    val sig = sv.sign(msg)
    start = System.currentTimeMillis()
    repeat(ITERATIONS) {
        sv.verify(msg, sig)
    }
    return BenchmarkResult(signMs, System.currentTimeMillis() - start)
}

private fun testJava24MlDsa65(msg: ByteArray): BenchmarkResult {
    val kp = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair()
    return benchmark(CryptoSignerVerifierMlDsa65(kp.private, kp.public), msg)
}

private fun testBouncyCastleMlDsa65(msg: ByteArray): BenchmarkResult {
    Security.addProvider(BouncyCastleProvider())
    val kp = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair()
    return benchmark(CryptoSignerVerifierBouncyCastle(kp.private, kp.public), msg)
}

private fun testLazySodium(msg: ByteArray): BenchmarkResult {
    val ls = LazySodiumJava(SodiumJava(LibraryLoader.Mode.BUNDLED_ONLY))
    val kp = ls.cryptoSignKeypair()
    return benchmark(CryptoSignerVerifierLazysodium(ls, kp.secretKey, kp.publicKey), msg)
}
