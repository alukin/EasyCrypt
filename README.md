# EasyCrypt

EasyCrypt is a Java 25 toolkit for authenticated encryption, digital signatures, X.509 identities, and encrypted key and wallet storage. It provides a Java library and a command-line tool built on the JDK cryptographic APIs and Bouncy Castle.

## What's new in 1.5.0

- **Authenticated encryption.** New AES-GCM messages and wallet writes use fresh 96-bit IVs. The streaming decryption API verifies the authentication tag before returning plaintext. The library can still read historical wallet, ECIES, and raw RSA data.
- **Post-quantum recipient encryption.** The library and CLI support single-recipient ML-KEM-768 CMS envelopes that interoperate with OpenSSL. The CLI checks the recipient identity, pinned trust anchor, and signed revocation information before encryption.
- **Opt-in post-quantum signing.** ML-DSA-65 supports detached signatures, PKCS#10 requests, and X.509 signing certificates. P-521 ECDSA remains the default signing profile. The Java/OpenSSL rehearsal covers both directions of the CMS exchange and checks that a retired signer is rejected after rotation. [Hosted interoperability rehearsal](https://github.com/alukin/EasyCrypt/actions/runs/52969995569)
- **Passphrase wallets and key storage.** Versioned wallets store the KDF algorithm, salt, and work factor as authenticated metadata. PKCS#8 exports use PBKDF2-HMAC-SHA256, and new PKCS#12 files use AES with PBMAC1 integrity protection.

See the [library guide](easycrypt/README.md) for the APIs, file formats, and migration notes.

## Build and run

Use a current security-patched JDK 25 LTS. Run the checked-in Maven wrapper from the repository root:

```sh
./mvnw clean verify
```

To install the library artifacts in your local Maven repository:

```sh
./mvnw -pl easycrypt,easycrypt-identity -am install
```

The library coordinates are `ua.cn.al:easycrypt:1.5.0` and `ua.cn.al:easycrypt-identity:1.5.0`. Both inherit from `ua.cn.al:easycrypt-parent:1.5.0`.

To build the command-line tool and view its commands:

```sh
./mvnw -pl easycrypt-util -am package
java -jar easycrypt-util/target/easycrypt.jar --help
```

## Modules

| Module | Purpose |
| --- | --- |
| [easycrypt](easycrypt/README.md) | Encryption, signatures, key derivation, wallets, keystores, and certificate operations |
| [easycrypt-identity](easycrypt-identity) | X.509 identities and certificate-based signing and verification |
| [easycrypt-util](easycrypt-util/README.md) | Command-line certificate tools and post-quantum CMS encryption and decryption |
| [easycrypt-examples](easycrypt-examples/README.md) | Java examples and OpenSSL interoperability instructions |
| [easycrypt-identity-examples](easycrypt-identity-examples) | Examples for the identity library |

For release packaging and Maven Central setup, see the [publishing guide](PUBLISHING.md). For earlier changes, see the [changelog](CHANGELOG).

## History and credits

EasyCrypt grew out of fb-crypto, an open-source project at FirstBridge. The earlier project had C++ and JavaScript counterparts with a shared interoperability test suite. This repository contains the Java implementation.

Thanks to Andrii Zinchenko for helping simplify the library API and to Serhii Lymar for the ElGamal implementation and other improvements.

## Contributing

Report bugs with reproduction steps or a small example. Send feature and fix pull requests to the `develop` branch. For project questions, contact Oleksiy Lukin at <alukin@gmail.com>.

EasyCrypt is licensed under the [Apache License 2.0](LICENSE-2.0.txt).
