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
package ua.cn.al.easycrypt;

import java.io.IOException;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import org.bouncycastle.cms.CMSException;
import ua.cn.al.easycrypt.impl.cms.PostQuantumCms;

/** Single-recipient RFC 9936 CMS encryption using ML-KEM-768 and AES-256-GCM. */
public final class PostQuantumCryptor {
    private static final int KEY_ENCIPHERMENT_BIT = 2;

    PostQuantumCryptor() {
    }

    /**
     * Encrypts up to 16 MiB to a currently valid ML-KEM-768 end-entity certificate.
     * Validate the recipient identity, certificate path, and revocation status
     * before calling. Use a separate signature or authenticated channel when
     * the recipient needs to verify the sender's identity.
     */
    public byte[] encrypt(byte[] plaintext, X509Certificate recipient) throws CryptoNotValidException {
        if (plaintext == null || recipient == null) {
            throw new CryptoNotValidException("Plaintext and recipient certificate are required");
        }
        try {
            recipient.checkValidity();
            if (recipient.getBasicConstraints() >= 0 || !permitsEncapsulation(recipient.getKeyUsage())) {
                throw new CryptoNotValidException("Expected an end-entity recipient certificate for key encipherment");
            }
            return PostQuantumCms.encrypt(plaintext, recipient);
        } catch (CertificateException | CMSException | IOException ex) {
            throw new CryptoNotValidException("ML-KEM CMS encryption failed", ex);
        }
    }

    /**
     * Returns plaintext after matching the local recipient certificate and
     * authenticating the envelope. Retained certificates can be used to read
     * old messages after certificate expiry or key rotation.
     */
    public byte[] decrypt(byte[] ciphertext, X509Certificate recipient, PrivateKey key)
            throws CryptoNotValidException {
        if (ciphertext == null || recipient == null || key == null) {
            throw new CryptoNotValidException("Ciphertext, recipient certificate and private key are required");
        }
        try {
            var envelope = PostQuantumCms.read(ciphertext);
            if (!envelope.matches(recipient)) {
                throw new CryptoNotValidException("The CMS envelope does not match the recipient certificate");
            }
            return envelope.decrypt(key);
        } catch (CertificateException | CMSException ex) {
            throw new CryptoNotValidException("ML-KEM CMS decryption failed", ex);
        }
    }

    private static boolean permitsEncapsulation(boolean[] usage) {
        if (usage == null) {
            return true;
        }
        if (usage.length <= KEY_ENCIPHERMENT_BIT || !usage[KEY_ENCIPHERMENT_BIT]) {
            return false;
        }
        for (int bit = 0; bit < usage.length; bit++) {
            if (bit != KEY_ENCIPHERMENT_BIT && usage[bit]) {
                return false;
            }
        }
        return true;
    }
}
