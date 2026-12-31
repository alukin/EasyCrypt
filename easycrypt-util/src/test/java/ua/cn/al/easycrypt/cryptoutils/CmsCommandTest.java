/*
 * Copyright (C) 2026 Oleksiy Lukin <al@cn.ua> and CONTRIBUTORS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ua.cn.al.easycrypt.cryptoutils;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cms.AuthEnvelopedData;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class CmsCommandTest {
    private static final String URI = "https://pilot.example.test/recipients/alice";
    private static final byte[] DATA = {0, 10, 13, (byte) 0xff};

    @TempDir
    Path directory;
    private Path input;
    private Path rootFile;
    private Path intermediateFile;
    private Path currentFile;
    private Path rotatedFile;
    private Path rootCrl;
    private Path issuerCrl;
    private Path rotatedCrl;
    private Path storeFile;
    private Path passwordFile;
    private String pin;

    @BeforeEach
    void createFixtures() throws Exception {
        var signing = KeyPairGenerator.getInstance("ML-DSA-65");
        var kem = KeyPairGenerator.getInstance("ML-KEM-768");
        var rootKeys = signing.generateKeyPair();
        var issuerKeys = signing.generateKeyPair();
        var currentKeys = kem.generateKeyPair();
        var rotatedKeys = kem.generateKeyPair();
        var rootName = new X500Name("CN=CLI Test Root");
        var issuerName = new X500Name("CN=CLI Test Issuer");
        var recipientName = new X500Name("CN=CLI Test Recipient");
        var root = certificate(rootName, rootName, 1, rootKeys, rootKeys, true);
        var issuer = certificate(rootName, issuerName, 2, issuerKeys, rootKeys, true);
        var current = certificate(issuerName, recipientName, 3, currentKeys, issuerKeys, false);
        var rotated = certificate(issuerName, recipientName, 4, rotatedKeys, issuerKeys, false);
        input = write("input.bin", DATA);
        rootFile = write("root.der", root.getEncoded());
        intermediateFile = write("issuer.der", issuer.getEncoded());
        currentFile = write("current.der", current.getEncoded());
        rotatedFile = write("rotated.der", rotated.getEncoded());
        pin = HexFormat.ofDelimiter(":").formatHex(MessageDigest.getInstance("SHA-256").digest(root.getEncoded()));
        rootCrl = crl("root.crl", root, rootKeys, null);
        issuerCrl = crl("issuer.crl", issuer, issuerKeys, null);
        rotatedCrl = crl("rotated.crl", issuer, issuerKeys, current.getSerialNumber());

        passwordFile = directory.resolve("password");
        Files.writeString(passwordFile, "test-only password\n");
        char[] password = "test-only password".toCharArray();
        storeFile = directory.resolve("recipients.p12");
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, password);
        store.setKeyEntry("old", currentKeys.getPrivate(), password, new X509Certificate[]{current, issuer, root});
        store.setKeyEntry("new", rotatedKeys.getPrivate(), password, new X509Certificate[]{rotated, issuer, root});
        try (var output = Files.newOutputStream(storeFile)) {
            store.store(output, password);
        }
    }

    @Test
    void opensBothKeyVersionsWithoutSelectingAnAlias() throws Exception {
        Path oldEnvelope = directory.resolve("old.cms");
        Path newEnvelope = directory.resolve("new.cms");
        assertSuccess(encrypt(currentFile, oldEnvelope, URI, pin, rootCrl, issuerCrl));
        assertSuccess(encrypt(rotatedFile, newEnvelope, URI, pin, rootCrl, rotatedCrl));
        Path oldPlain = directory.resolve("old.bin");
        Path newPlain = directory.resolve("new.bin");
        assertSuccess(decrypt(oldEnvelope, oldPlain));
        assertSuccess(decrypt(newEnvelope, newPlain));
        assertArrayEquals(DATA, Files.readAllBytes(oldPlain));
        assertArrayEquals(DATA, Files.readAllBytes(newPlain));

        Path wrongAlias = directory.resolve("wrong-alias.bin");
        assertEquals(65, decrypt(oldEnvelope, wrongAlias, "--alias", "new").code());
        assertFalse(Files.exists(wrongAlias));
    }

    @Test
    void rejectsRevocationAndMissingTrustChecksBeforeWriting() throws Exception {
        Path output = directory.resolve("rejected.cms");
        assertEquals(65, encrypt(currentFile, output, URI, pin, rootCrl, rotatedCrl).code());
        assertEquals(65, encrypt(currentFile, output, URI, pin, issuerCrl).code());
        assertEquals(65, encrypt(currentFile, output, URI, "00".repeat(32), rootCrl, issuerCrl).code());
        assertEquals(65, encrypt(currentFile, output, URI + "-other", pin, rootCrl, issuerCrl).code());
        assertFalse(Files.exists(output));
    }

    @Test
    void rejectsTamperedTagsAndPreservesExistingOutput() throws Exception {
        Path valid = directory.resolve("valid.cms");
        assertSuccess(encrypt(currentFile, valid, URI, pin, rootCrl, issuerCrl));
        Path tampered = tamperTag(valid);

        Path output = directory.resolve("output.bin");
        assertEquals(65, decrypt(tampered, output).code());
        assertFalse(Files.exists(output));
        byte[] original = {7, 8, 9};
        Files.write(output, original);
        assertEquals(65, decrypt(tampered, output).code());
        assertEquals(73, decrypt(valid, output).code());
        assertArrayEquals(original, Files.readAllBytes(output));
    }

    @Test
    void authenticatesAnEmptyPayloadAndRejectsItsTamperedTag() throws Exception {
        Files.write(input, new byte[0]);
        Path valid = directory.resolve("empty.cms");
        assertSuccess(encrypt(currentFile, valid, URI, pin, rootCrl, issuerCrl));
        Path output = directory.resolve("empty.bin");
        assertSuccess(decrypt(valid, output));
        assertEquals(0, Files.size(output));

        Path rejected = directory.resolve("rejected-empty.bin");
        assertEquals(65, decrypt(tamperTag(valid), rejected).code());
        assertFalse(Files.exists(rejected));
    }

    private Path tamperTag(Path valid) throws Exception {
        var content = ContentInfo.getInstance(ASN1Primitive.fromByteArray(Files.readAllBytes(valid)));
        var env = AuthEnvelopedData.getInstance(content.getContent());
        byte[] tag = env.getMac().getOctets().clone();
        tag[0] ^= 1;
        var invalid = new AuthEnvelopedData(env.getOriginatorInfo(), env.getRecipientInfos(),
                env.getAuthEncryptedContentInfo(), env.getAuthAttrs(), new DEROctetString(tag), env.getUnauthAttrs());
        return write("tampered.cms", new ContentInfo(content.getContentType(), invalid).getEncoded());
    }

    private Path write(String name, byte[] bytes) throws Exception {
        return Files.write(directory.resolve(name), bytes);
    }

    private static X509Certificate certificate(X500Name issuer, X500Name subject, long serial, KeyPair keys,
            KeyPair signingKeys, boolean ca) throws Exception {
        Instant now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial),
                Date.from(now.minusSeconds(30)), Date.from(now.plusSeconds(3600)), subject, keys.getPublic());
        if (ca) {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyEncipherment));
            builder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, URI)));
        }
        var signer = new JcaContentSignerBuilder("ML-DSA-65").build(signingKeys.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    private Path crl(String name, X509Certificate issuer, KeyPair keys, BigInteger revoked) throws Exception {
        Instant now = Instant.now();
        var builder = new JcaX509v2CRLBuilder(issuer.getSubjectX500Principal(), Date.from(now.minusSeconds(5)));
        builder.setNextUpdate(Date.from(now.plusSeconds(300)));
        if (revoked != null) {
            builder.addCRLEntry(revoked, Date.from(now.minusSeconds(5)), CRLReason.superseded);
        }
        var signer = new JcaContentSignerBuilder("ML-DSA-65").build(keys.getPrivate());
        return write(name, new JcaX509CRLConverter().getCRL(builder.build(signer)).getEncoded());
    }

    private Result encrypt(Path recipient, Path output, String uri, String fingerprint, Path... crls) {
        var args = new ArrayList<>(List.of("encrypt", "--in", input.toString(), "--out", output.toString(),
                "--recipient", recipient.toString(), "--recipient-uri", uri, "--trust-anchor", rootFile.toString(),
                "--trust-anchor-sha256", fingerprint, "--intermediate", intermediateFile.toString()));
        for (Path crl : crls) {
            args.add("--crl");
            args.add(crl.toString());
        }
        return run(args);
    }

    private Result decrypt(Path input, Path output, String... options) {
        var args = new ArrayList<>(List.of("decrypt", "--in", input.toString(), "--out", output.toString(),
                "--keystore", storeFile.toString(), "--password-file", passwordFile.toString()));
        args.addAll(List.of(options));
        return run(args);
    }

    private static Result run(List<String> args) {
        var error = new StringWriter();
        var command = new CommandLine(new CmsCommand()).setErr(new PrintWriter(error));
        int code = command.execute(args.toArray(String[]::new));
        return new Result(code, error.toString());
    }

    private static void assertSuccess(Result result) {
        assertEquals(0, result.code(), result.error());
    }

    private record Result(int code, String error) {
    }
}
