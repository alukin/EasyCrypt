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
package ua.cn.al.easycrypt.impl.cms;

import java.io.IOException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.cms.AuthEnvelopedData;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.GCMParameters;
import org.bouncycastle.asn1.cms.KEMRecipientInfo;
import org.bouncycastle.asn1.cms.OtherRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.operator.OutputAEADEncryptor;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.impl.CryptoRandom;

/** Internal RFC 9936 profile shared by the library and CLI. */
public final class PostQuantumCms {

    public static final int MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024;
    public static final int MAX_ENVELOPE_BYTES = MAX_PLAINTEXT_BYTES + 64 * 1024;
    private static final int TAG_BYTES = 16;
    private static final SecureRandom RANDOM = CryptoRandom.create();

    private PostQuantumCms() {
    }

    public static boolean hasRecipientKey(X509Certificate certificate) {
        var spki = SubjectPublicKeyInfo.getInstance(certificate.getPublicKey().getEncoded());
        return NISTObjectIdentifiers.id_alg_ml_kem_768.equals(spki.getAlgorithm().getAlgorithm())
                && spki.getAlgorithm().getParameters() == null;
    }

    public static byte[] encrypt(byte[] plaintext, X509Certificate certificate)
            throws CMSException, CertificateEncodingException, IOException {
        if (plaintext.length > MAX_PLAINTEXT_BYTES) {
            throw new CMSException("Plaintext exceeds the 16 MiB limit");
        }
        if (!hasRecipientKey(certificate)) {
            throw new CMSException("Recipient certificate must contain an ML-KEM-768 key");
        }
        var bc = CryptoConfig.getProvider();
        var generator = new CMSAuthEnvelopedDataGenerator();
        generator.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(certificate, CMSAlgorithm.AES256_WRAP)
                .setProvider(bc)
                .setSecureRandom(RANDOM)
                .setKDF(CMSAlgorithm.SHA256_HKDF));
        var encryptor = (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM)
                .setProvider(bc)
                .setSecureRandom(RANDOM)
                .build();
        return generator.generate(new CMSProcessableByteArray(plaintext), encryptor).getEncoded();
    }

    public static Envelope read(byte[] encoded) throws CMSException {
        if (encoded.length == 0 || encoded.length > MAX_ENVELOPE_BYTES) {
            throw new CMSException("Invalid CMS envelope size");
        }
        try {
            var content = ContentInfo.getInstance(ASN1Primitive.fromByteArray(encoded));
            if (!CMSObjectIdentifiers.authEnvelopedData.equals(content.getContentType())) {
                throw new CMSException("Expected CMS AuthEnvelopedData");
            }
            var envelope = AuthEnvelopedData.getInstance(content.getContent());
            validateProfile(envelope);
            return new Envelope(new CMSAuthEnvelopedData(content).getRecipientInfos().getRecipients().iterator().next());
        } catch (RuntimeException | IOException ex) {
            throw new CMSException("Malformed CMS envelope", ex);
        }
    }

    private static void validateProfile(AuthEnvelopedData envelope) throws CMSException {
        var encrypted = envelope.getAuthEncryptedContentInfo();
        if (!CMSObjectIdentifiers.data.equals(encrypted.getContentType())
                || !CMSAlgorithm.AES256_GCM.equals(encrypted.getContentEncryptionAlgorithm().getAlgorithm())
                || encrypted.getEncryptedContent() == null
                || encrypted.getEncryptedContent().getOctets().length > MAX_PLAINTEXT_BYTES) {
            throw new CMSException("Expected attached AES-256-GCM content within the 16 MiB limit");
        }
        var gcm = GCMParameters.getInstance(encrypted.getContentEncryptionAlgorithm().getParameters());
        if (gcm == null || gcm.getNonce().length != 12 || gcm.getIcvLen() != TAG_BYTES
                || envelope.getMac().getOctets().length != TAG_BYTES) {
            throw new CMSException("Expected a 96-bit GCM nonce and a 128-bit tag");
        }
        var recipients = envelope.getRecipientInfos();
        if (recipients.size() != 1) {
            throw new CMSException("Expected exactly one CMS recipient");
        }
        var info = RecipientInfo.getInstance(recipients.getObjectAt(0)).getInfo();
        if (!(info instanceof OtherRecipientInfo other) || !CMSObjectIdentifiers.id_ori_kem.equals(other.getType())) {
            throw new CMSException("Expected a CMS KEM recipient");
        }
        var kem = KEMRecipientInfo.getInstance(other.getValue());
        if (!NISTObjectIdentifiers.id_alg_ml_kem_768.equals(kem.getKem().getAlgorithm())
                || kem.getKem().getParameters() != null || kem.getKemct().getOctets().length != 1088
                || !CMSAlgorithm.SHA256_HKDF.equals(kem.getKdf())
                || !CMSAlgorithm.AES256_WRAP.equals(kem.getWrap().getAlgorithm())
                || kem.getWrap().getParameters() != null || kem.getKekLength() != 32) {
            throw new CMSException("Expected ML-KEM-768, HKDF-SHA256 and AES-256 key wrap");
        }
    }

    /** A validated envelope header. Plaintext is available only after successful authentication. */
    public static final class Envelope {
        private final RecipientInformation recipient;

        private Envelope(RecipientInformation recipient) {
            this.recipient = recipient;
        }

        public boolean matches(X509Certificate certificate) throws CertificateEncodingException {
            return hasRecipientKey(certificate) && recipient.getRID().match(new JcaX509CertificateHolder(certificate));
        }

        public byte[] decrypt(PrivateKey privateKey) throws CMSException {
            return recipient.getContent(new JceKEMAuthEnvelopedRecipient(privateKey).setProvider(CryptoConfig.getProvider()));
        }
    }
}
