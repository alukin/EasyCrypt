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

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoFactory;
import ua.cn.al.easycrypt.CryptoNotValidException;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PostQuantumPilotTest {

    private static final String RECIPIENT_URI = "https://pilot.example.test/recipients/alice";
    private static final int KEY_ENCIPHERMENT_BIT = 2;

    @TempDir
    Path directory;
    private KeyPair issuerKeys;
    private X509Certificate trustAnchor;

    @BeforeEach
    void prepareTestCa() throws Exception {
        issuerKeys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        trustAnchor = PostQuantumExample.createIssuerCertificate(issuerKeys);
    }

    @Test
    void rotatesRecipientAndRestoresBothKeysFromPkcs12Backup() throws Exception {
        var bc = CryptoConfig.getProvider();
        var generator = KeyPairGenerator.getInstance("ML-KEM-768", bc);
        KeyPair current = generator.generateKeyPair();
        KeyPair replacement = generator.generateKeyPair();
        X509Certificate currentCertificate = issue(current, RECIPIENT_URI);
        X509Certificate replacementCertificate = issue(replacement, RECIPIENT_URI);
        Instant now = Instant.now();
        var cryptor = CryptoFactory.newInstance().getPostQuantumCryptor();

        byte[] earlier = "before rotation".getBytes(UTF_8);
        validateRecipient(currentCertificate, RECIPIENT_URI, trustAnchor,
                issueCrl(1, now.minusSeconds(10), now.plusSeconds(3600), null));
        byte[] earlierEnvelope = cryptor.encrypt(earlier, currentCertificate);

        byte[] later = "after rotation".getBytes(UTF_8);
        X509CRL rotationCrl = issueCrl(2, now.minusSeconds(5), now.plusSeconds(3600),
                currentCertificate.getSerialNumber());
        assertEquals(BasicReason.REVOKED, assertThrows(CertPathValidatorException.class,
                () -> validateRecipient(currentCertificate, RECIPIENT_URI, trustAnchor, rotationCrl)).getReason());
        validateRecipient(replacementCertificate, RECIPIENT_URI, trustAnchor, rotationCrl);
        byte[] laterEnvelope = cryptor.encrypt(later, replacementCertificate);
        assertThrows(CryptoNotValidException.class,
                () -> cryptor.decrypt(earlierEnvelope, currentCertificate, replacement.getPrivate()));

        char[] password = new char[32];
        var random = new SecureRandom();
        for (int i = 0; i < password.length; i++) {
            password[i] = (char) ('A' + random.nextInt(26));
        }
        try {
            Path activeStore = directory.resolve("recipient.p12");
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, password);
            store.setKeyEntry("recipient-v1", current.getPrivate(), password,
                    new X509Certificate[]{currentCertificate, trustAnchor});
            saveStore(store, activeStore, password);
            store = loadStore(activeStore, password);
            store.setKeyEntry("recipient-v2", replacement.getPrivate(), password,
                    new X509Certificate[]{replacementCertificate, trustAnchor});
            saveStore(store, activeStore, password);

            Path backup = Files.copy(activeStore, directory.resolve("recipient-backup.p12"));
            assertThrows(IOException.class, () -> loadStore(backup, "incorrect".toCharArray()));
            KeyStore restored = loadStore(backup, password);
            assertArrayEquals(earlier, decryptStored(earlierEnvelope, restored, "recipient-v1", password));
            assertArrayEquals(later, decryptStored(laterEnvelope, restored, "recipient-v2", password));
            assertThrows(CryptoNotValidException.class,
                    () -> decryptStored(earlierEnvelope, restored, "recipient-v2", password));
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    @Test
    void rejectsMissingStaleAndIncorrectlySignedRevocationData() throws Exception {
        var recipient = issue(KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair(), RECIPIENT_URI);
        Instant now = Instant.now();
        X509CRL stale = issueCrl(1, now.minusSeconds(300), now.minusSeconds(60), null);
        for (X509CRL unavailable : Arrays.asList(null, stale)) {
            var error = assertThrows(CertPathValidatorException.class,
                    () -> validateRecipient(recipient, RECIPIENT_URI, trustAnchor, unavailable));
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS, error.getReason());
        }
        var otherIssuer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        X509CRL incorrectSignature = issueCrl(2, now.minusSeconds(5), now.plusSeconds(3600), null,
                otherIssuer.getPrivate());
        assertThrows(CertPathValidatorException.class,
                () -> validateRecipient(recipient, RECIPIENT_URI, trustAnchor, incorrectSignature));
    }

    @Test
    void rejectsWrongRecipientIdentityAndUntrustedIssuer() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        X509Certificate recipient = issue(keys, RECIPIENT_URI);
        Instant now = Instant.now();
        X509CRL crl = issueCrl(1, now.minusSeconds(5), now.plusSeconds(3600), null);
        validateRecipient(recipient, RECIPIENT_URI, trustAnchor, crl);
        assertThrows(CertPathValidatorException.class,
                () -> validateRecipient(recipient, "https://pilot.example.test/recipients/bob", trustAnchor, crl));

        var otherIssuer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        X509Certificate otherAnchor = PostQuantumExample.createIssuerCertificate(otherIssuer);
        assertThrows(CertPathValidatorException.class,
                () -> validateRecipient(recipient, RECIPIENT_URI, otherAnchor, crl));
    }

    @Test
    void rejectsMlKemCertificateWithAdditionalKeyUsage() throws Exception {
        var keys = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        Instant now = Instant.now();
        var issuer = X500Name.getInstance(trustAnchor.getSubjectX500Principal().getEncoded());
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.TWO, Date.from(now.minusSeconds(5)),
                Date.from(now.plusSeconds(3600)), new X500Name("CN=Pilot Recipient"), keys.getPublic());
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, RECIPIENT_URI)));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyEncipherment | KeyUsage.digitalSignature));
        var signer = new JcaContentSignerBuilder("ML-DSA-65").build(issuerKeys.getPrivate());
        var recipient = new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        X509CRL crl = issueCrl(1, now.minusSeconds(5), now.plusSeconds(3600), null);
        var error = assertThrows(CertPathValidatorException.class,
                () -> validateRecipient(recipient, RECIPIENT_URI, trustAnchor, crl));
        assertEquals("ML-KEM certificates may only permit key encipherment", error.getMessage());
        var cryptor = CryptoFactory.newInstance().getPostQuantumCryptor();
        assertThrows(CryptoNotValidException.class, () -> cryptor.encrypt(new byte[1], recipient));
    }

    private X509Certificate issue(KeyPair recipient, String recipientUri) throws Exception {
        return PostQuantumExample.issueRecipientCertificate(
                trustAnchor, issuerKeys.getPrivate(), recipient.getPublic(), recipientUri);
    }

    private X509CRL issueCrl(int number, Instant from, Instant until, BigInteger revokedSerial) throws Exception {
        return issueCrl(number, from, until, revokedSerial, issuerKeys.getPrivate());
    }

    private X509CRL issueCrl(int number, Instant from, Instant until, BigInteger revokedSerial, PrivateKey signingKey)
            throws Exception {
        return issueCrl(trustAnchor, signingKey, number, from, until, revokedSerial);
    }

    static X509CRL issueCrl(X509Certificate issuer, PrivateKey signingKey, int number, Instant from,
            Instant until, BigInteger revokedSerial) throws Exception {
        var builder = new JcaX509v2CRLBuilder(issuer.getSubjectX500Principal(), Date.from(from));
        builder.setNextUpdate(Date.from(until));
        builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(number)));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(issuer.getPublicKey()));
        if (revokedSerial != null) {
            builder.addCRLEntry(revokedSerial, Date.from(from), CRLReason.superseded);
        }
        var signer = new JcaContentSignerBuilder("ML-DSA-65").build(signingKey);
        return new JcaX509CRLConverter().getCRL(builder.build(signer));
    }

    static void validateRecipient(X509Certificate recipient, String expectedUri, X509Certificate issuer,
            X509CRL crl) throws Exception {
        boolean[] keyUsage = recipient.getKeyUsage();
        if (keyUsage == null || keyUsage.length <= KEY_ENCIPHERMENT_BIT || !keyUsage[KEY_ENCIPHERMENT_BIT]) {
            throw new CertPathValidatorException("The recipient certificate must permit key encipherment");
        }
        for (int bit = 0; bit < keyUsage.length; bit++) {
            if (bit != KEY_ENCIPHERMENT_BIT && keyUsage[bit]) {
                throw new CertPathValidatorException("ML-KEM certificates may only permit key encipherment");
            }
        }

        var target = new X509CertSelector();
        target.setBasicConstraints(-2);
        target.setSubjectPublicKeyAlgID(NISTObjectIdentifiers.id_alg_ml_kem_768.getId());
        target.addSubjectAlternativeName(GeneralName.uniformResourceIdentifier, expectedUri);
        validateWithCrl(recipient, target, issuer, crl);
    }

    static void validateSigningIdentity(X509Certificate signer, X500Principal expectedSubject,
            X509Certificate issuer, X509CRL crl) throws Exception {
        var target = new X509CertSelector();
        target.setSubject(expectedSubject);
        target.setBasicConstraints(-2);
        target.setSubjectPublicKeyAlgID(NISTObjectIdentifiers.id_ml_dsa_65.getId());
        target.setKeyUsage(new boolean[]{true});
        validateWithCrl(signer, target, issuer, crl);
    }

    private static void validateWithCrl(X509Certificate certificate, X509CertSelector target,
            X509Certificate issuer, X509CRL crl) throws Exception {
        Date now = new Date();
        if (crl == null || crl.getThisUpdate().after(now) || crl.getNextUpdate() == null
                || !crl.getNextUpdate().after(now)) {
            throw new CertPathValidatorException("A current issuer CRL is required", null, null, -1,
                    BasicReason.UNDETERMINED_REVOCATION_STATUS);
        }
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(issuer, null)));
        parameters.setDate(now);
        parameters.setTargetCertConstraints(target);
        parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(List.of(crl))));
        var validator = CertPathValidator.getInstance("PKIX");
        var revocation = (PKIXRevocationChecker) validator.getRevocationChecker();
        revocation.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                PKIXRevocationChecker.Option.NO_FALLBACK));
        parameters.addCertPathChecker(revocation);
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(certificate));
        validator.validate(path, parameters);
    }

    static KeyStore loadStore(Path file, char[] password) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(file)) {
            store.load(input, password);
        }
        return store;
    }

    static void saveStore(KeyStore store, Path file, char[] password) throws Exception {
        try (var output = Files.newOutputStream(file)) {
            store.store(output, password);
        }
    }

    static byte[] decryptStored(byte[] envelope, KeyStore store, String alias, char[] password) throws Exception {
        X509Certificate certificate = (X509Certificate) store.getCertificate(alias);
        PrivateKey key = (PrivateKey) store.getKey(alias, password);
        return CryptoFactory.newInstance().getPostQuantumCryptor().decrypt(envelope, certificate, key);
    }
}
