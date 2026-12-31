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
import java.security.Provider;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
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
        X509Certificate certificate = issueRecipientCertificate(issuer, recipient);
        certificate.checkValidity();
        certificate.verify(issuer.getPublic());

        byte[] plaintext = "EasyCrypt post-quantum example".getBytes(UTF_8);
        var generator = new CMSAuthEnvelopedDataGenerator();
        generator.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(certificate, CMSAlgorithm.AES256_WRAP)
                .setProvider(bc)
                .setKDF(CMSAlgorithm.SHA256_HKDF));
        var encryptor = (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM)
                .setProvider(bc)
                .build();
        byte[] encoded = generator.generate(new CMSProcessableByteArray(plaintext), encryptor).getEncoded();

        var message = new CMSAuthEnvelopedData(encoded);
        RecipientInformation entry = message.getRecipientInfos().get(new JceKEMRecipientId(certificate));
        byte[] decrypted = entry.getContent(new JceKEMAuthEnvelopedRecipient(recipient.getPrivate()).setProvider(bc));
        if (!Arrays.equals(plaintext, decrypted)) {
            throw new IllegalStateException("CMS decryption did not recover the original message");
        }
        System.out.println("Verified the ML-DSA-65 recipient certificate signature and the ML-KEM-768 CMS round trip.");
    }

    private static X509Certificate issueRecipientCertificate(KeyPair issuer, KeyPair recipient) throws Exception {
        Instant now = Instant.now();
        BigInteger serial = new BigInteger(159, new SecureRandom()).setBit(158);
        var builder = new JcaX509v3CertificateBuilder(
                new X500Name("CN=Example Issuer"), serial,
                Date.from(now.minus(1, ChronoUnit.MINUTES)), Date.from(now.plus(1, ChronoUnit.DAYS)),
                new X500Name("CN=Example Recipient"), recipient.getPublic());
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyEncipherment));
        var signer = new JcaContentSignerBuilder("ML-DSA-65").build(issuer.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }
}
