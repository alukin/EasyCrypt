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
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.cms.AuthEnvelopedData;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.KEMRecipientInfo;
import org.bouncycastle.asn1.cms.OtherRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoFactory;
import ua.cn.al.easycrypt.csr.CertificateRequestData;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

@EnabledIfSystemProperty(named = "easycrypt.test.openssl", matches = "true")
class PostQuantumOpenSslTest {

    // Include zero, CRLF, and non-ASCII bytes to detect accidental text conversion.
    private static final byte[] PAYLOAD = {0, 1, 13, 10, (byte) 0xa5, (byte) 0xff};

    @TempDir
    Path directory;

    @Test
    void interchangesMlDsaSignaturesAndRejectsTheRetiredSigningCertificate() throws Exception {
        var factory = CryptoFactory.newInstance(CryptoConfig.createMlDsa65());
        var rootKeys = factory.getKeyGenerator().generateKeys();
        var signingKeys = factory.getKeyGenerator().generateKeys();
        var rootData = new CertificateRequestData();
        rootData.setSubjectAttribute("CN", "EasyCrypt ML-DSA Test Root");
        rootData.processCertData(true);
        var signerData = new CertificateRequestData();
        signerData.setSubjectAttribute("CN", "EasyCrypt ML-DSA Test Signer");
        signerData.processCertData(false);
        var certificates = factory.getX509CertOperations();
        var root = certificates.createSelfSignedX509v3(rootKeys, rootData);
        var request = certificates.createX509CertificateRequest(signingKeys, signerData, false, "");
        Date start = new Date();
        var certificate = certificates.signCert(request, root, rootKeys.getPrivate(), start,
                new Date(start.getTime() + TimeUnit.HOURS.toMillis(1)));
        assertNotNull(certificate);
        var replacementKeys = factory.getKeyGenerator().generateKeys();
        var replacementRequest = certificates.createX509CertificateRequest(replacementKeys, signerData, false, "");
        var replacement = certificates.signCert(replacementRequest, root, rootKeys.getPrivate(), start,
                new Date(start.getTime() + TimeUnit.HOURS.toMillis(1)));
        assertNotNull(replacement);

        var expectedSigner = new X500Principal("CN=EasyCrypt ML-DSA Test Signer");
        Instant now = Instant.now();
        var currentCrl = PostQuantumPilotTest.issueCrl(root, rootKeys.getPrivate(), 1,
                now.minusSeconds(10), now.plusSeconds(3600), null);
        var rotationCrl = PostQuantumPilotTest.issueCrl(root, rootKeys.getPrivate(), 2,
                now.minusSeconds(5), now.plusSeconds(3600), certificate.getSerialNumber());
        PostQuantumPilotTest.validateSigningIdentity(certificate, expectedSigner, root, currentCrl);
        assertEquals(CertPathValidatorException.BasicReason.REVOKED, assertThrows(CertPathValidatorException.class,
                () -> PostQuantumPilotTest.validateSigningIdentity(certificate, expectedSigner, root, rotationCrl)).getReason());
        PostQuantumPilotTest.validateSigningIdentity(replacement, expectedSigner, root, rotationCrl);

        writePem("root.pem", root);
        writePem("signer.pem", certificate);
        writePem("replacement.pem", replacement);
        writePem("current.crl.pem", currentCrl);
        writePem("rotation.crl.pem", rotationCrl);
        verifySigner(true, "current.crl.pem", "signer.pem");
        assertTrue(verifySigner(false, "rotation.crl.pem", "signer.pem").contains("certificate revoked"));
        verifySigner(true, "rotation.crl.pem", "replacement.pem");

        var signer = factory.getCryptoSiganture();
        signer.setPrivateKey(signingKeys.getPrivate());
        Files.write(directory.resolve("message.bin"), PAYLOAD);
        Files.write(directory.resolve("java.sig"), signer.sign(PAYLOAD));
        openSsl("pkeyutl", "-verify", "-certin", "-inkey", "signer.pem", "-in", "message.bin",
                "-sigfile", "java.sig");
        signer.setPrivateKey(replacementKeys.getPrivate());
        Files.write(directory.resolve("replacement.sig"), signer.sign(PAYLOAD));
        openSsl("pkeyutl", "-verify", "-certin", "-inkey", "replacement.pem", "-in", "message.bin",
                "-sigfile", "replacement.sig");

        openSsl("genpkey", "-algorithm", "ML-DSA-65", "-out", "openssl.key");
        openSsl("pkey", "-in", "openssl.key", "-pubout", "-outform", "DER", "-out", "openssl.pub");
        openSsl("pkeyutl", "-sign", "-inkey", "openssl.key", "-in", "message.bin", "-out", "openssl.sig");
        var verifier = factory.getCryptoSiganture();
        verifier.setTheirPublicKey(factory.getKeyReader().deserializePublicKey(
                Files.readAllBytes(directory.resolve("openssl.pub"))));
        assertTrue(verifier.verify(PAYLOAD, Files.readAllBytes(directory.resolve("openssl.sig"))));
    }

    @Test
    void openSslVerifiesJavaChainAndJavaDecryptsOpenSslEnvelope() throws Exception {
        var bc = CryptoConfig.getProvider();
        var issuer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var recipient = KeyPairGenerator.getInstance("ML-KEM-768", bc).generateKeyPair();
        var issuerCertificate = PostQuantumExample.createIssuerCertificate(issuer);
        var recipientCertificate = PostQuantumExample.issueRecipientCertificate(
                issuerCertificate, issuer.getPrivate(), recipient.getPublic(), "urn:easycrypt:interop:recipient");
        writePem("issuer.pem", issuerCertificate);
        writePem("recipient.pem", recipientCertificate);

        openSsl("verify", "-x509_strict", "-check_ss_sig", "-trusted", "issuer.pem", "recipient.pem");
        Files.write(directory.resolve("payload.bin"), PAYLOAD);
        openSsl("cms", "-encrypt", "-binary", "-aes-256-gcm", "-aes256-wrap",
                "-in", "payload.bin", "-outform", "DER", "-out", "envelope.der", "-recip", "recipient.pem");

        byte[] envelope = Files.readAllBytes(directory.resolve("envelope.der"));
        assertEnvelopeProfile(envelope);
        byte[] decrypted = CryptoFactory.newInstance().getPostQuantumCryptor()
                .decrypt(envelope, recipientCertificate, recipient.getPrivate());
        assertArrayEquals(PAYLOAD, decrypted);
    }

    @Test
    void javaVerifiesOpenSslChainAndOpenSslDecryptsJavaEnvelope() throws Exception {
        openSsl("req", "-new", "-x509", "-newkey", "ML-DSA-65", "-noenc", "-days", "1",
                "-subj", "/CN=OpenSSL Test Issuer", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash",
                "-keyout", "issuer.key", "-out", "issuer.pem");
        openSsl("genpkey", "-algorithm", "ML-KEM-768", "-out", "recipient.key");
        openSsl("pkey", "-in", "recipient.key", "-pubout", "-out", "recipient.pub");
        Files.writeString(directory.resolve("recipient.ext"), """
                keyUsage=critical,keyEncipherment
                subjectKeyIdentifier=hash
                authorityKeyIdentifier=keyid:always
                """);
        openSsl("x509", "-new", "-force_pubkey", "recipient.pub", "-subj", "/CN=OpenSSL Test Recipient",
                "-CA", "issuer.pem", "-CAkey", "issuer.key", "-set_serial", "2", "-days", "1",
                "-extfile", "recipient.ext", "-out", "recipient.pem");

        X509Certificate recipientCertificate = readCertificate("recipient.pem");
        PostQuantumExample.validateTestChain(recipientCertificate, readCertificate("issuer.pem"));
        byte[] envelope = CryptoFactory.newInstance().getPostQuantumCryptor().encrypt(PAYLOAD, recipientCertificate);
        assertEnvelopeProfile(envelope);
        Files.write(directory.resolve("envelope.der"), envelope);
        openSsl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "envelope.der",
                "-recip", "recipient.pem", "-inkey", "recipient.key", "-out", "recovered.bin");

        assertArrayEquals(PAYLOAD, Files.readAllBytes(directory.resolve("recovered.bin")));
    }

    private static void assertEnvelopeProfile(byte[] encoded) throws Exception {
        var content = ContentInfo.getInstance(ASN1Primitive.fromByteArray(encoded));
        assertEquals(CMSObjectIdentifiers.authEnvelopedData, content.getContentType());
        var envelope = AuthEnvelopedData.getInstance(content.getContent());
        assertEquals(CMSAlgorithm.AES256_GCM,
                envelope.getAuthEncryptedContentInfo().getContentEncryptionAlgorithm().getAlgorithm());
        var recipients = envelope.getRecipientInfos();
        assertEquals(1, recipients.size());
        var info = OtherRecipientInfo.getInstance(RecipientInfo.getInstance(recipients.getObjectAt(0)).getInfo());
        assertEquals(CMSObjectIdentifiers.id_ori_kem, info.getType());
        var kem = KEMRecipientInfo.getInstance(info.getValue());
        assertEquals(NISTObjectIdentifiers.id_alg_ml_kem_768, kem.getKem().getAlgorithm());
        assertEquals(CMSAlgorithm.SHA256_HKDF, kem.getKdf());
        assertEquals(CMSAlgorithm.AES256_WRAP, kem.getWrap().getAlgorithm());
    }

    private X509Certificate readCertificate(String fileName) throws Exception {
        try (var input = Files.newInputStream(directory.resolve(fileName))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    private void writePem(String fileName, Object value) throws Exception {
        try (var writer = new JcaPEMWriter(Files.newBufferedWriter(directory.resolve(fileName)))) {
            writer.writeObject(value);
        }
    }

    private void openSsl(String... arguments) throws Exception {
        openSsl(true, arguments);
    }

    private String verifySigner(boolean success, String crl, String certificate) throws Exception {
        return openSsl(success, "verify", "-x509_strict", "-check_ss_sig", "-trusted", "root.pem",
                "-CRLfile", crl, "-crl_check", certificate);
    }

    private String openSsl(boolean success, String... arguments) throws Exception {
        var command = new ArrayList<>(List.of("openssl"));
        command.addAll(List.of(arguments));
        Path log = directory.resolve("openssl.log");
        Process process = new ProcessBuilder(command)
                .directory(directory.toFile())
                .redirectErrorStream(true)
                .redirectOutput(log.toFile())
                .start();
        if (!process.waitFor(15, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("OpenSSL command timed out: " + String.join(" ", command));
        }
        String result = Files.readString(log);
        if ((process.exitValue() == 0) != success) {
            fail(String.join(" ", command) + " returned " + process.exitValue() + ":\n" + result);
        }
        return result;
    }
}
