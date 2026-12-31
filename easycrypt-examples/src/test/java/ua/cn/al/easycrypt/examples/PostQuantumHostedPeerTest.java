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
package ua.cn.al.easycrypt.examples;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import ua.cn.al.easycrypt.CryptoConfig;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PostQuantumHostedPeerTest {

    private static final String JAVA_URI = "https://pilot.example.test/recipients/java";
    private static final String OPENSSL_URI = "https://pilot.example.test/recipients/openssl";

    @Test
    @EnabledIfSystemProperty(named = "easycrypt.hosted.phase", matches = "prepare")
    void prepareJavaPeer() throws Exception {
        Path publicFiles = Files.createDirectories(directory().resolve("public"));
        Path privateFiles = Files.createDirectories(directory().resolve("private"));
        var issuer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var issuerCertificate = PostQuantumExample.createIssuerCertificate(issuer);
        var generator = KeyPairGenerator.getInstance("ML-KEM-768", CryptoConfig.getProvider());
        var current = generator.generateKeyPair();
        var replacement = generator.generateKeyPair();
        var currentCertificate = PostQuantumExample.issueRecipientCertificate(
                issuerCertificate, issuer.getPrivate(), current.getPublic(), JAVA_URI);
        var replacementCertificate = PostQuantumExample.issueRecipientCertificate(
                issuerCertificate, issuer.getPrivate(), replacement.getPublic(), JAVA_URI);
        writePem(publicFiles.resolve("issuer.pem"), issuerCertificate);
        Files.writeString(publicFiles.resolve("issuer.sha256"), fingerprint(issuerCertificate) + "\n");
        writePem(publicFiles.resolve("recipient-v1.pem"), currentCertificate);
        writePem(publicFiles.resolve("recipient-v2.pem"), replacementCertificate);
        var now = Instant.now();
        writePem(publicFiles.resolve("current.crl.pem"), PostQuantumPilotTest.issueCrl(
                issuerCertificate, issuer.getPrivate(), 1, now.minusSeconds(10), now.plusSeconds(3600), null));
        writePem(publicFiles.resolve("rotation.crl.pem"), PostQuantumPilotTest.issueCrl(
                issuerCertificate, issuer.getPrivate(), 2, now.minusSeconds(5), now.plusSeconds(3600),
                currentCertificate.getSerialNumber()));

        byte[] entropy = new byte[32];
        new SecureRandom().nextBytes(entropy);
        char[] password = HexFormat.of().formatHex(entropy).toCharArray();
        try {
            Files.writeString(privateFiles.resolve("password"), new String(password));
            var store = KeyStore.getInstance("PKCS12");
            store.load(null, password);
            store.setKeyEntry("recipient-v1", current.getPrivate(), password,
                    new X509Certificate[]{currentCertificate, issuerCertificate});
            store.setKeyEntry("recipient-v2", replacement.getPrivate(), password,
                    new X509Certificate[]{replacementCertificate, issuerCertificate});
            PostQuantumPilotTest.saveStore(store, privateFiles.resolve("recipient.p12"), password);
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(entropy, (byte) 0);
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "easycrypt.hosted.phase", matches = "send")
    void encryptForOpenSslPeer() throws Exception {
        Path peerPublic = directory().resolve("peer-public");
        var issuer = readCertificate(peerPublic.resolve("issuer.pem"));
        assertEquals(Files.readString(peerPublic.resolve("issuer.sha256")).strip(), fingerprint(issuer));
        var current = readCertificate(peerPublic.resolve("recipient-v1.pem"));
        var replacement = readCertificate(peerPublic.resolve("recipient-v2.pem"));
        var currentCrl = readCrl(peerPublic.resolve("current.crl.pem"));
        var rotationCrl = readCrl(peerPublic.resolve("rotation.crl.pem"));
        Path outgoing = Files.createDirectories(directory().resolve("outgoing"));
        PostQuantumPilotTest.validateRecipient(current, OPENSSL_URI, issuer, currentCrl);
        writeEnvelope(outgoing, "v1", current);
        var error = assertThrows(CertPathValidatorException.class,
                () -> PostQuantumPilotTest.validateRecipient(current, OPENSSL_URI, issuer, rotationCrl));
        assertEquals(BasicReason.REVOKED, error.getReason());
        PostQuantumPilotTest.validateRecipient(replacement, OPENSSL_URI, issuer, rotationCrl);

        writeEnvelope(outgoing, "v2", replacement);
    }

    @Test
    @EnabledIfSystemProperty(named = "easycrypt.hosted.phase", matches = "receive")
    void decryptFromOpenSslPeer() throws Exception {
        Path privateFiles = directory().resolve("private");
        char[] password = Files.readString(privateFiles.resolve("password")).toCharArray();
        try {
            KeyStore store = PostQuantumPilotTest.loadStore(privateFiles.resolve("recipient.p12"), password);
            for (String version : new String[]{"v1", "v2"}) {
                byte[] envelope = Files.readAllBytes(directory().resolve("incoming").resolve(version + ".cms"));
                PostQuantumOpenSslTest.assertEnvelopeProfile(envelope);
                assertArrayEquals(payload("openssl", version),
                        PostQuantumPilotTest.decryptStored(envelope, store, "recipient-" + version, password));
            }
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static void writeEnvelope(Path outgoing, String version, X509Certificate recipient) throws Exception {
        byte[] envelope = PostQuantumExample.encrypt(payload("java", version), recipient, CryptoConfig.getProvider());
        PostQuantumOpenSslTest.assertEnvelopeProfile(envelope);
        Files.write(outgoing.resolve(version + ".cms"), envelope);
    }

    private static byte[] payload(String peer, String version) {
        return ("EasyCrypt hosted pilot " + peer + " " + version + "\r\n\u0000\u00a5\u00ff")
                .getBytes(ISO_8859_1);
    }

    private static Path directory() {
        return Path.of(System.getProperty("easycrypt.hosted.dir"));
    }

    private static String fingerprint(X509Certificate certificate) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
    }

    private static void writePem(Path path, Object value) throws Exception {
        try (var writer = new JcaPEMWriter(Files.newBufferedWriter(path))) {
            writer.writeObject(value);
        }
    }

    private static X509Certificate readCertificate(Path path) throws Exception {
        try (var input = Files.newInputStream(path)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    private static X509CRL readCrl(Path path) throws Exception {
        try (var input = Files.newInputStream(path)) {
            return (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(input);
        }
    }
}
