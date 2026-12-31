## EsyCrypt examples

This is utility to generate CSR for X.509 v.3, check certificates, etc

## Compilation

Use JDK 25 LTS with current security updates. From the repository root, run `./mvnw -pl easycrypt-examples -am clean verify`.

## Examples

`StreamingExample` shows bounded AES-GCM decryption that verifies the tag before returning plaintext.

`PostQuantumExample` creates an ML-KEM-768 recipient certificate signed by an ML-DSA-65 test CA and validates the chain against that CA. It uses temporary keys generated in memory and round-trips the message with Bouncy Castle CMS AuthEnvelopedData, HKDF-SHA256, AES-256 key wrap, and AES-256-GCM. [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) · [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)

From the repository root:

```sh
./mvnw -pl easycrypt-examples -am install
./mvnw -pl easycrypt-examples exec:java -Dexec.mainClass=ua.cn.al.easycrypt.examples.PostQuantumExample
```

### OpenSSL interoperability

With OpenSSL 4.0.4 on `PATH`, run the opt-in tests from the repository root:

```sh
./mvnw -pl easycrypt-examples -am verify -Deasycrypt.test.openssl=true
```

Each implementation validates the other's ML-DSA-65 certificate chain and decrypts its CMS envelope. The tests check the encoded algorithm identifiers and the recovered binary payload. OpenSSL generates test-only keys in the test's temporary directory. Production integration needs a deployment-specific trust and revocation policy, key storage, and tests with the intended recipients. [OpenSSL CMS documentation](https://docs.openssl.org/4.0/man1/openssl-cms/)
