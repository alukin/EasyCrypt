## EsyCrypt examples

This is utility to generate CSR for X.509 v.3, check certificates, etc

## Compilation

Use JDK 25 LTS with current security updates. From the repository root, run `./mvnw -pl easycrypt-examples -am clean verify`.

## Examples

`StreamingExample` shows bounded AES-GCM decryption that verifies the tag before returning plaintext.

`PostQuantumExample` creates an ML-KEM-768 recipient certificate signed by an ML-DSA-65 test CA and validates the chain against that CA. It generates temporary keys in memory and calls `CryptoFactory.getPostQuantumCryptor()` for the CMS round trip. `Introduction` uses the same API and signs the envelope with the opt-in ML-DSA-65 profile. [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) · [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)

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

Each implementation validates the other's ML-DSA-65 certificate chain and decrypts its CMS envelope. The tests check the encoded algorithm identifiers and the recovered binary payload. OpenSSL generates test-only keys in the test's temporary directory. [OpenSSL CMS documentation](https://docs.openssl.org/4.0/man1/openssl-cms/)

### Recipient pilot

Run the local pilot with JDK 25 from the repository root:

```sh
./mvnw -pl easycrypt-examples -am test -Dtest=PostQuantumPilotTest -Dsurefire.failIfNoSpecifiedTests=false
```

The pilot uses one issuing CA and synthetic recipients. It validates the expected recipient URI and ML-KEM-768 public key against an explicit trust anchor and a current signed CRL. The recipient certificate must allow only key encipherment. The pilot rejects revoked certificates, missing or stale CRLs, incorrectly signed CRLs, and unexpected recipients. It rotates the recipient key under a new alias, restores the password-protected PKCS#12 backup, and decrypts messages written before and after rotation. [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html) · [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html)

### Hosted dry run

Run **Hosted post-quantum pilot** from the repository's Actions tab. Separate standard GitHub-hosted jobs run the packaged EasyCrypt CLI and OpenSSL. Each issues its own temporary certificates and CRLs, validates the peer's public material, and exchanges synthetic CMS envelopes before and after rotation. Each job decrypts both incoming envelopes and checks the exact payload bytes. The workflow bootstraps test trust from artifacts within the same run. Only public certificates, fingerprints, CRLs, and ciphertext are uploaded. Each peer keeps its temporary private keys on its own runner.

Rerun both jobs together so each peer receives artifacts generated in the same attempt. The OpenSSL runner also checks detached ML-DSA-65 signatures and uses a signed CRL to reject a retired signer and accept its replacement.

### Partner pilot

For a partner pilot:

1. Record the intended recipient, endpoint, and supported CMS profile. Verify the trust anchor fingerprint through an authenticated channel and agree on the recipient URI and CRL source. Keep the latest accepted CRL number so an older still-valid CRL cannot replace it.
2. Provision a distinct alias for each key generation. Keep PKCS#12 files and their passphrases in separate access-controlled stores. Verify backup restoration before enabling the new alias. Retain prior decryption keys according to the agreed data-retention and incident-response policies.
3. Exchange synthetic payloads in both directions. Verify profile and byte-for-byte recovery through the actual transport. Rotate the recipient certificate, confirm the old certificate is rejected for new sends, and confirm authorized recovery of earlier messages from backup. Expand only after both sides record those results.
4. For signing, provision distinct ML-DSA-65 signing certificates, agree how to bind them to the intended sender, and exchange detached signatures over the exact payload bytes. Check the signer chain and current CRL before accepting a signature. Confirm both peers reject the retired signer after rotation and accept the replacement. Retain the verification keys and applicable policy records for archived signatures.
5. If the pilot fails, stop new pilot sends and preserve the ability to read messages already sent. Require an explicit policy decision for any alternative protection.
