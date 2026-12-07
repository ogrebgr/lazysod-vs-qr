# Kotlin project for testing and comparing performance of lazysodium-java (ed25591) vs quantum resistant ML-DSA-65 ("native" java and BouncyCastle) for signing/verifying

The purpose of this project is to compare the performance of the two algorithms (and respective implementations).


TL;DR: **ML-DSA-65 is approximately 12 times slower at signing and about twice as slow at verification compared to lazysodium-java.**

[Blog article showing the results](https://kibersigurnost.eu/2026/12/07/https-kibersigurnost-eu-2026-12-07-comparing-performance-lazysodium-java-kotlin-ed25519-ml-dsa-65/])