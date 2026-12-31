## esycrypt-util

This is utility to generate CSR for X.509 v.3, check certificates, etc

##Compilation

Use JDK 25 LTS with current security updates. From the repository root, run `./mvnw -pl easycrypt-util -am clean verify`.

## Post-quantum CMS pilot

The opt-in `cms` commands use a single ML-KEM-768 recipient and the pilot's CMS AuthEnvelopedData profile with HKDF-SHA256, AES-256 key wrap, and AES-256-GCM. They accept attached payloads up to 16 MiB. [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) · [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html)

From the repository root, encrypt for the intended recipient:

```sh
java -jar easycrypt-util/target/easycrypt.jar cms encrypt \
  --in message.bin --out message.cms \
  --recipient recipient.pem --recipient-uri https://pilot.example.test/recipients/alice \
  --trust-anchor issuer.pem --trust-anchor-sha256 "$ISSUER_SHA256" \
  --crl issuer.crl.pem
```

Set `ISSUER_SHA256` to the CA certificate fingerprint independently verified through your trust channel. Certificate and CRL files may be PEM or DER. For an intermediate CA, repeat `--intermediate` in order from the recipient's issuer toward the pinned trust anchor. Supply the latest complete, unscoped CRL for each issuing CA with repeated `--crl` options. The command validates revocation using those local CRLs. Distribute updated CRLs through your authenticated channel.

Decrypt with a local password-protected PKCS#12 store:

```sh
java -jar easycrypt-util/target/easycrypt.jar cms decrypt \
  --in message.cms --out recovered.bin --keystore recipient.p12
```

The command prompts for the PKCS#12 password. Use `--password-file` with a protected, single-line UTF-8 file for automation. Keep retained keys under their original aliases so the command can match earlier envelopes against the stored certificates. If multiple entries match, select one with `--alias`.

Use a new output path on a filesystem that supports hard links. Decryption publishes the completed file only after authentication succeeds. Existing output files are preserved.

The [hosted pilot](../easycrypt-examples/README.md#hosted-dry-run) exercises the packaged CLI against OpenSSL in both directions, including recipient rotation.

##Examples

### Help

```
./easycrypt -h
```

### Generate self-signed X.509 certificate using template
```
./easycrypt certreq -t CR_person_template.properties --selfsigned --rqtype personal
```
