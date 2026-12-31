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

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientId;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import ua.cn.al.easycrypt.CryptoConfig;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Demonstrates RFC 9936 CMS encryption and an ML-DSA-signed recipient certificate. */
public final class PostQuantumExample {

    private PostQuantumExample() {
    }

    public static void main(String[] args) throws Exception {
        Provider bc = CryptoConfig.getProvider();
        KeyPair issuer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        KeyPair recipient = KeyPairGenerator.getInstance("ML-KEM-768", bc).generateKeyPair();
        X509Certificate issuerCertificate = createIssuerCertificate(issuer);
        X509Certificate certificate = issueRecipientCertificate(issuerCertificate,
                issuer.getPrivate(), recipient.getPublic(), "urn:easycrypt:example:recipient");
        validateTestChain(certificate, issuerCertificate);

        byte[] plaintext = "EasyCrypt post-quantum example".getBytes(UTF_8);
        byte[] encoded = encrypt(plaintext, certificate, bc);
        byte[] decrypted = decrypt(encoded, certificate, recipient.getPrivate(), bc);
        if (!Arrays.equals(plaintext, decrypted)) {
            throw new IllegalStateException("CMS decryption did not recover the original message");
        }
        System.out.println("Verified the ML-DSA-65 recipient certificate and the ML-KEM-768 CMS round trip.");
    }

    static byte[] encrypt(byte[] plaintext, X509Certificate recipient, Provider bc) throws Exception {
        var generator = new CMSAuthEnvelopedDataGenerator();
        generator.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(recipient, CMSAlgorithm.AES256_WRAP)
                .setProvider(bc)
                .setKDF(CMSAlgorithm.SHA256_HKDF));
        var encryptor = (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM)
                .setProvider(bc)
                .build();
        return generator.generate(new CMSProcessableByteArray(plaintext), encryptor).getEncoded();
    }

    static byte[] decrypt(byte[] encoded, X509Certificate certificate, PrivateKey key, Provider bc) throws Exception {
        var message = new CMSAuthEnvelopedData(encoded);
        RecipientInformation entry = message.getRecipientInfos().get(new JceKEMRecipientId(certificate));
        if (entry == null) {
            throw new IllegalArgumentException("The CMS message has no entry for this recipient");
        }
        return entry.getContent(new JceKEMAuthEnvelopedRecipient(key).setProvider(bc));
    }

    static X509Certificate createIssuerCertificate(KeyPair issuer) throws Exception {
        var name = new X500Name("CN=Example Issuer");
        var builder = certificateBuilder(name, name, issuer.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        var extensions = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                extensions.createSubjectKeyIdentifier(issuer.getPublic()));
        return signCertificate(builder, issuer.getPrivate());
    }

    static X509Certificate issueRecipientCertificate(X509Certificate issuer, PrivateKey issuerKey,
            PublicKey recipient, String recipientUri) throws Exception {
        var issuerName = X500Name.getInstance(issuer.getSubjectX500Principal().getEncoded());
        var builder = certificateBuilder(issuerName, new X500Name("CN=Example Recipient"), recipient);
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyEncipherment));
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, recipientUri)));
        var extensions = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(issuer));
        builder.addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(recipient));
        return signCertificate(builder, issuerKey);
    }

    static void validateTestChain(X509Certificate recipient, X509Certificate issuer) throws Exception {
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(recipient));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(issuer, null)));
        parameters.setRevocationEnabled(false); // This example generates a short-lived test CA and no CRL.
        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }

    private static JcaX509v3CertificateBuilder certificateBuilder(X500Name issuer, X500Name subject, PublicKey key) {
        Instant now = Instant.now();
        BigInteger serial = new BigInteger(159, new SecureRandom()).setBit(158);
        return new JcaX509v3CertificateBuilder(issuer, serial,
                Date.from(now.minus(1, ChronoUnit.MINUTES)), Date.from(now.plus(1, ChronoUnit.DAYS)), subject, key);
    }

    private static X509Certificate signCertificate(JcaX509v3CertificateBuilder builder, PrivateKey issuerKey)
            throws Exception {
        var signer = new JcaContentSignerBuilder("ML-DSA-65").build(issuerKey);
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }
}
