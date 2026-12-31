## EsyCrypt examples

This is utility to generate CSR for X.509 v.3, check certificates, etc

## Compilation

Use JDK 25 LTS with current security updates. From the repository root, run `./mvnw -pl easycrypt-examples -am clean verify`.

## Examples

`StreamingExample` shows bounded AES-GCM decryption that verifies the tag before returning plaintext.

`PostQuantumExample` creates an ML-KEM-768 recipient certificate signed with JDK ML-DSA-65, verifies its signature with the issuer key, and performs a Bouncy Castle CMS AuthEnvelopedData round trip using HKDF-SHA256, AES-256 key wrap, and AES-256-GCM. It uses temporary keys generated in memory and demonstrates [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html). Production integration still needs certificate trust validation, key storage, and interoperability verification with the intended recipients.

From the repository root:

```sh
./mvnw -pl easycrypt-examples -am install
./mvnw -pl easycrypt-examples exec:java -Dexec.mainClass=ua.cn.al.easycrypt.examples.PostQuantumExample
```
