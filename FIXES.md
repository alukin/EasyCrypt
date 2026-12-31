# EasyCrypt Publishing and Fix Plan

The first phase prepares the Maven project structure and artifacts for publishing. The crypto and correctness fixes follow that restructuring so module boundaries and artifact names are stable before compatibility-sensitive changes begin.

## Phase 0: Prepare the library modules for public Maven publishing

**Status:** Implemented locally. The opt-in profile stages and signs binary/source/Javadoc JARs and the parent POM with uploads disabled by default. The release uses the project signing key and the verified `ua.cn.al` namespace in Central. [Publishing guide](PUBLISHING.md)

**Manual steps still outstanding:** Register/verify `ua.cn.al` in Central Portal, put a Central user token in Maven `settings.xml` as server `central`, configure a GPG signing key, then build and review a signed release bundle. Publishing itself remains a separate manual action.

Publish only the reusable `easycrypt` and `easycrypt-identity` libraries for public Maven builds. The CLI, examples, and identity examples remain project tools and are not release artifacts. Maven Central is the intended public repository. The repository is already a Maven reactor, but the root POM has no publishing configuration, and the CLI assembly uses a fixed `easycrypt` filename even though its Maven artifactId is `easycryptutil`.

### 0.1 Define the published artifact set

- Publish `easycrypt` and `easycrypt-identity` as the consumer-facing libraries.
- Exclude `easycrypt-util`, `easycrypt-examples`, and `easycrypt-identity-examples` from release/deploy while retaining them in the source repository and development reactor as useful.
- Keep existing library coordinates stable if already released; verify the coordinates and dependency relationship before configuring release automation.

### 0.2 Separate library packaging from executable packaging

- Ensure `easycrypt` and `easycrypt-identity` publish ordinary dependency-aware JARs with POM metadata, rather than shaded/uber JARs.
- Keep the CLI executable assembly as a local build output only; it must not be attached to either published library artifact or replace a Maven artifact.
- Make all inter-module dependencies resolve through the reactor and published coordinates consistently.

### 0.3 Make the parent and modules publishable

- Give the parent POM a clear artifactId/name and retain its `pom` packaging so published child POMs can resolve their parent. Publish this small support POM with the libraries; it is required to resolve their published Maven POMs.
- Add release metadata needed by the selected Maven repository (project URL, SCM, license, developers, and descriptions) to the appropriate published POMs.
- Configure source and Javadoc artifacts for library modules and make compiler/JDK requirements consistent across POMs and documentation.
- Configure Maven Central release metadata, staging/publishing, and required artifact signing for the library modules. Keep credentials and signing secrets outside the repository.

### 0.4 Verify the publication shape

- Build the reactor and inspect each candidate artifact and generated POM, including dependency scopes, parent coordinates, and classifiers.
- Verify that a clean consumer project can resolve the published library coordinates and compile against their public APIs.
- Document the release command and list the two library modules being released. Validate artifacts locally; do not publish to Maven Central as part of this structural phase.

**Acceptance criteria:** Intended libraries produce correctly named, dependency-aware Maven artifacts with usable POMs and source/Javadoc attachments; examples are not accidentally released; CLI packaging cannot replace a library artifact; release credentials are not committed.

## 1. Correct password-based key derivation

**Status:** Implemented. New-key derivation uses PBKDF2-HMAC-SHA256 with 600,000 iterations and requires a 16-byte minimum salt. New passphrase wallets store the format version, KDF algorithm, salt, and iteration count as authenticated metadata. Raw-key wallets and the historical derivation remain readable. [Passphrase wallet migration](easycrypt/README.md#passphrase-derived-keys)

- Keep new derivations at a suitably costly, documented work factor with an explicit-iteration overload; avoid baking the count into the implementation.
- Generate a fresh 16-byte salt for every passphrase wallet save and provide a salt-generation helper for callers using raw keys.
- Preserve the old 16-iteration derivation as a deprecated compatibility method. The passphrase format carries its KDF settings, and raw-key callers retain any external settings needed to reopen existing files.
- Reject invalid passwords, salts, and iteration values, clear temporary password material and `PBEKeySpec` state, and report unavailable algorithms as exceptions rather than returning `null`.

**Acceptance criteria:** The new API uses documented parameters and can reproduce derived keys from retained metadata; legacy key derivation remains explicitly callable; invalid input produces a documented exception rather than `null` or an unchecked failure.

## Phase 2: Make AES-GCM nonce handling safe and predictable

**Status:** Implemented. Symmetric messages and the no-IV wallet save methods generate a full, random 96-bit IV per operation. The message reader accepts the transmitted IV, including repeated decryptions. The wallet layout and historical out-of-band salt reader remain available.

- Separate nonce assignment for encryption from loading a nonce for decryption. Decryption must accept the nonce carried by the message, including repeated decryptions.
- Ensure encryption obtains a fresh nonce for every operation, or clearly require and validate caller-provided unique nonces. Do not present a comparison with only the current nonce as reuse protection.
- Define whether the salt is part of the transmitted IV or supplied out of band, and make the message format and API follow one consistent rule.
- Avoid returning the mutable internal IV array; validate IV and nonce lengths before copying.
- Propagate cipher initialization failures instead of logging them and returning an uninitialized cipher.

**Acceptance criteria:** Repeated decryption of a valid message succeeds; each encryption under a key uses a unique nonce according to the selected API contract; malformed IV/nonce lengths fail with clear exceptions; GCM authentication failures remain failures and never return plaintext.

## Phase 3: Harden AEAD message parsing

**Status:** Implemented. AEAD and legacy AES-GCM parsers validate headers, signed lengths, overflow-safe payload bounds, exact input consumption, payload limits, and minimum tag length; malformed data raises `CryptoNotValidException` before allocation.

- Check the minimum message length before reading the IV or length fields.
- Reject negative lengths, integer overflow, declared sizes beyond the configured maximum, and any mismatch between declared lengths and remaining bytes.
- Validate minimum ciphertext length for the configured authentication tag before attempting decryption.
- Make malformed input consistently produce the library's documented checked exception (or a single documented parsing exception), rather than leaking `BufferUnderflowException` and array allocation errors.
- Review the legacy `Ciphered` parser for equivalent bounds and size checks.

**Acceptance criteria:** Truncated, oversized, negative-length, inconsistent-length, and tag-short messages are rejected before large allocations or cipher use; valid current-format messages still parse.

## Phase 4: Fix and clarify RSA encryption behavior

**Status:** Implemented. Legacy PKCS#1 v1.5 encryption is deprecated and limited to one modulus-sized block. `CryptoFactory.getRsaHybridCryptor()` exposes the versioned AES-256-GCM envelope with RSA-OAEP-SHA256 key wrapping and authenticated header metadata. New hybrid encryption requires RSA keys of at least 2,048 bits. Compatibility tests open ciphertext written by the previous implementation in both formats.

- Correct the API documentation to reflect the actual maximum plaintext size for the selected RSA key and padding.
- Prefer hybrid encryption for arbitrary-size data: generate a random symmetric key, encrypt the payload with authenticated encryption, and wrap the key with RSA using an approved padding scheme such as OAEP.
- If the existing raw RSA mode must remain for compatibility, impose a clear input-size limit and label the mode as legacy; do not claim that it chunks large messages.
- Define and test the serialized hybrid envelope, including versioning and authentication of relevant metadata.

**Acceptance criteria:** Large-message behavior matches the documented contract; encryption rejects unsupported inputs clearly or uses the hybrid format; new RSA encryption avoids PKCS#1 v1.5 encryption for the recommended path; compatibility behavior is documented.

## Phase 5: Repair keystore status and lifecycle behavior

**Status:** Implemented. Successful saves return true; opens replace cached entries and clear stale state on failure; file streams are scoped; null passwords consistently mean an empty password and uninitialized/invalid operations fail cleanly.

- Make `PKCS12KeyStore.save` return `true` after a successful store and `false` on failure.
- Clear or rebuild aliases and certificates when opening another keystore so results do not accumulate across calls.
- Close file streams with try-with-resources, including keystore creation.
- Review null-password handling and report failures consistently.

**Acceptance criteria:** Successful saves report success, failed saves report failure, and repeated opens expose only entries from the most recently opened store.

## Phase 6: Complete certificate validation contracts

**Status:** Implemented. Certificate validity now explicitly checks only the inclusive date range; direct signer checks also require issuer/subject name agreement and signature verification. Private/public key matching uses sign/verify challenges, and validator documentation states it does not perform full PKIX checks.

- Document what `ExtCert.isValid` verifies and distinguish validity dates from trust-chain, signature, key-usage, and revocation checks.
- Implement only the checks the API promises; make unsupported checks explicit rather than implying full certificate validation.
- Review private-key/certificate matching and certificate-chain validation entry points for consistent error reporting.

**Acceptance criteria:** Callers can tell which certificate properties were checked, and APIs do not imply trust validation when they only check dates or key correspondence.

## Phase 7: Align build requirements and documentation

**Status:** Implemented. The build and documentation require Java 25 LTS. The Maven wrapper uses Maven 3.10.3 with a distribution checksum. The parent manages Bouncy Castle provider, PKIX, and utility artifacts at 1.87. The X.509 test setup now creates its own output directory.

**Acceptance criteria:** A user can determine the minimum supported JDK and actual cryptographic behavior from the documentation without conflicting claims.

## Phase 8: Authenticate stream input and prepare post-quantum migration

- **Implemented.** `CryptoFactory.decryptAuthenticated` accepts a bounded AES-GCM stream and returns plaintext only after tag verification. The older cipher input stream is deprecated. A compatibility test opens a wallet created with the historical passphrase derivation.
- **Interoperability verified.** `PostQuantumExample` uses an ML-KEM-768 CMS envelope and an ML-DSA-65 test CA. The opt-in tests verify both envelope directions and both certificate chains with OpenSSL 4.0.4.
- **Local pilot verified.** `PostQuantumPilotTest` covers recipient identity, PKIX validation with a current signed CRL, PKCS#12 backup restoration, and recipient rotation. Follow the [partner pilot steps](easycrypt-examples/README.md#partner-pilot) when onboarding each recipient.
- **Hosted dry run verified.** Separate EasyCrypt and OpenSSL runners exchanged public trust material and CMS envelopes through GitHub Actions. Both peers rejected the retired recipient for new encryption and recovered the original payload bytes for both key versions. [Successful GitHub Actions run](https://github.com/alukin/EasyCrypt/actions/runs/52963529236)
- **Opt-in CLI implemented.** `easycrypt-util cms encrypt` validates recipient identity, the pinned certificate chain, and current issuer CRLs. `cms decrypt` selects a matching PKCS#12 key, including retained keys, and publishes a new output file after authentication. The hosted workflow exercises the packaged CLI against OpenSSL.
- **Library defaults aligned with NIST guidance.** The public ML-KEM-768 CMS cryptor shares the tested profile and takes a caller-validated recipient certificate. The legacy asymmetric factory path decrypts existing ECIES and raw RSA. New PKCS#8 exports use PBKDF2-HMAC-SHA256. New PKCS#12 writes use AES and PBMAC1. See [cryptographic defaults](easycrypt/README.md#cryptographic-defaults) for the API and compatibility details.
- **Opt-in post-quantum signing implemented.** The ML-DSA-65 profile generates keys, signs data, creates PKCS#10 requests, and issues X.509 signing certificates. Identity signing and verification select the profile from the certificate. The rollout starts with side-by-side deployment of new ML-DSA trust anchors and signers, with retention of historical P-521 verification keys. [Signing API and migration notes](easycrypt/README.md#opt-in-ml-dsa-65-signatures)
- **Signer rotation rehearsal implemented.** Java PKIX and OpenSSL both reject a retired ML-DSA-65 signing certificate after its issuer revokes it, accept the replacement, and verify detached signatures across implementations. The hosted workflow includes these checks. An authorized partner exchange remains the rollout gate. [Partner pilot steps](easycrypt-examples/README.md#partner-pilot)
- **Migration planning.** Preserve the current raw-key wallet readers and externally stored KDF parameters during any future format change. For new key establishment and signatures, prioritize the P-256 transition before 2028 and standalone RSA and P-521 before 2033 under the [NIST transition schedule](https://csrc.nist.gov/projects/crypto-transitions/timelines). Prioritize encryption for data that needs long-term confidentiality.

## Suggested work sequence

1. Configure the two library modules for Maven Central and leave the CLI/examples unpublished.
2. Restructure Maven packaging and release metadata; validate generated artifacts without publishing them.
3. Agree on compatibility requirements for existing encrypted messages and RSA ciphertexts.
4. Fix and validate AES-GCM nonce handling and AEAD parsing.
5. Add versioned KDF metadata to passphrase wallets and preserve the raw-key reader.
6. Replace or constrain RSA encryption and document migration behavior.
7. Fix keystore lifecycle/status behavior and clarify certificate validation.
8. Align the Java version and module documentation with the final implementation.

For each implementation step, add focused regression tests for its acceptance criteria and run the relevant module tests before moving on.
