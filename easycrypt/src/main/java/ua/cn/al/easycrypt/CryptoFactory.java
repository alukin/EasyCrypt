/*
 * Copyright (C) 2018-2024 Oleksiy Lukin <alukin@gmail.com> and CONTRIBUTORS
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
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.NoSuchPaddingException;
import lombok.extern.slf4j.Slf4j;
import ua.cn.al.easycrypt.csr.X509CertOperations;
import ua.cn.al.easycrypt.impl.ecc.KeyGeneratorEC;
import ua.cn.al.easycrypt.impl.rsa.KeyGeneratorRSA;
import ua.cn.al.easycrypt.impl.CryptoSignatureImpl;
import ua.cn.al.easycrypt.impl.ecc.AsymJCEECDHImpl;
import ua.cn.al.easycrypt.impl.ecc.ElGamalCryptoImpl;
import ua.cn.al.easycrypt.impl.ecc.AsymJCEIESImpl;
import ua.cn.al.easycrypt.impl.JCEDigestImpl;
import ua.cn.al.easycrypt.impl.KeyReaderImpl;
import ua.cn.al.easycrypt.impl.KeyWriterImpl;
import ua.cn.al.easycrypt.impl.KeyGeneratorMlDsa;
import ua.cn.al.easycrypt.impl.csr.X509CertOperationsImpl;
import ua.cn.al.easycrypt.impl.ecc.SymJCEImpl;
import ua.cn.al.easycrypt.impl.rsa.AsymCryptorRSAImpl;

/**
 * Factory that creates configured implementations of Crypto interfaces. These
 * all crypto routines that could be used with any supported encryption system
 * defined in CryptoParams,
 *
 * @author alukin@gmail.com
 */
@Slf4j
public class CryptoFactory {

    private final CryptoParams params;

    private CryptoFactory(CryptoParams p) {
        params = p;
    }

    /**
     * Creates instance of factory with parameters
     *
     * @param p set of crypto parameters, @see CryptoParams
     * @return ready to use factory with defined parameter set
     */
    public static CryptoFactory newInstance(CryptoParams p) {
        return new CryptoFactory(p);
    }

    /**
     * Creates a factory with the default settings from {@link CryptoConfig#createDefaultParams()}.
     *
     * @return a factory with the default parameters
     */
    public static CryptoFactory newInstance() {
        return new CryptoFactory(CryptoConfig.createDefaultParams());
    }

    /**
     * Instantiates symmetrical crypto routines with agreed parameters
     *
     * @return symmetrical crypto routines instance
     */
    public SymCryptor getSymCryptor() {
        return new SymJCEImpl(params);
    }

    /**
     * Creates the historical EasyCrypt ECDH/ECDHE protocol implementation.
     * @return an instance for compatibility with that protocol
     * @deprecated Use {@link #getPostQuantumCryptor()} for new recipient encryption.
     */
    @Deprecated
    public AsymCryptorDH getAsymCryptorDH() {
        requireLegacyCurve();
        return new AsymJCEECDHImpl(params);
    }

    /**
     * Creates a legacy reader for ECIES or single-block RSA ciphertext,
     * depending on the factory parameters.
     *
     * @return a decrypt-only cryptor for the configured legacy format
     * @deprecated Use {@link #getPostQuantumCryptor()} for new recipient encryption,
     * or {@link #getRsaHybridCryptor()} for an existing RSA recipient.
     */
    @Deprecated
    public AsymCryptor getAsymCryptor() throws CryptoNotValidException {
        if ("EC".equals(params.signatureSchema)) {
            return new AsymJCEIESImpl(params, false);
        }
        if ("RSA".equals(params.signatureSchema)) {
            return new AsymCryptorRSAImpl(params, false);
        }
        throw new CryptoNotValidException("Legacy asymmetric decryption requires EC or RSA parameters");
    }

    /** Creates the ML-KEM-768 CMS cryptor for new recipient encryption. */
    public PostQuantumCryptor getPostQuantumCryptor() {
        return new PostQuantumCryptor();
    }

    /**
     * Creates a cryptor for authenticated RSA envelopes.
     *
     * @return the version 1 RSA envelope cryptor
     * @throws CryptoNotValidException if this factory does not use RSA parameters
     */
    public RsaHybridCryptor getRsaHybridCryptor() throws CryptoNotValidException {
        if (!"RSA".equals(params.getSignatureSchema())) {
            throw new CryptoNotValidException("Hybrid RSA requires an RSA factory configuration");
        }
        return new AsymCryptorRSAImpl(params, false);
    }
    
    /**
     * Creates instance of signer and signature verificator for defined
     * encryption scheme
     *
     * @return signer/verifier instance
     */
    public CryptoSignature getCryptoSiganture() {
        return new CryptoSignatureImpl(params);
    }


    /**
     * Creates the historical ElGamal cryptor.
     * @return an instance for compatibility with that format
     * @deprecated Use {@link #getPostQuantumCryptor()} for new recipient encryption.
     */
    @Deprecated
    public ElGamalCrypto getElGamalCrypto() {
        requireLegacyCurve();
        return new ElGamalCryptoImpl(params);
    }

    private void requireLegacyCurve() {
        if (!"EC".equals(params.signatureSchema)) {
            throw new IllegalStateException("This legacy operation requires EC parameters");
        }
    }

    /**
     * Creates instance of various digesters. Default digester could be
     * different for different values of CryptoParans. It is optimized by
     * security and performance. But anyway any implemented digester is
     * available.
     *
     * @return
     */
    public Digester getDigesters() {
        return new JCEDigestImpl(params);
    }

    /**
     * Creates key reader instance, able to read keys in different formats.
     * Usually, key reader does not depend on encryption Schema
     *
     * @return Key reader instance
     */
    public KeyReader getKeyReader() {
        return new KeyReaderImpl();
    }

    /**
     * Creates key write instance, able to write keys in different formats.
     * Usually, key rwriter does not depend on encryption Schema
     *
     * @return Key reader instance
     */
    public KeyWriter getKeyWriter() {
        return new KeyWriterImpl();
    }

    /**
     * Creates instance of key generator.
     *
     * @return Key generator for chosen crypto scheme
     */
    public KeyGenerator getKeyGenerator() {
        return switch (params.signatureSchema) {
            case "EC" -> new KeyGeneratorEC(params);
            case CryptoConfig.ML_DSA_65 -> new KeyGeneratorMlDsa(params);
            default -> new KeyGeneratorRSA(params);
        };
    }

    public X509CertOperations getX509CertOperations(){
        return new X509CertOperationsImpl(params);
    } 
    
    /**
     * Crypto parameters that are in use of current CryptoFactory instance
     * @return Crypto parameters that are in use 
     */
    public CryptoParams getCryptoParams() {
        return params;
    }

    public DigestOutputStream getDigestOutputStream(OutputStream sink) {
        MessageDigest digest=null;
        try {
            digest = MessageDigest.getInstance(params.digester);
        } catch (NoSuchAlgorithmException ex) {
            log.error("Can not create digester for {}",params.digester, ex);
        }
        return new DigestOutputStream(sink, digest);
    }

    /** Creates a low-level AES-GCM stream. Supply a fresh IV for each encryption with the same key. */
    public CipherOutputStream getCipherOutputStream(OutputStream sink, byte[] IV, byte[] key) throws CryptoNotValidException {
        SymCryptor sc = getSymCryptor();
        sc.setIV(IV);
        sc.setKey(key);
        try {
            Cipher c = sc.getCipher(Cipher.ENCRYPT_MODE);
            return new CipherOutputStream(sink, c);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException ex) {
           throw new CryptoNotValidException("Can not create cipher", ex);
        }
    }

    /**
     * Authenticates and decrypts one AES-GCM message from {@code source}.
     * The input is ciphertext followed by the tag, as written by
     * {@link #getCipherOutputStream(OutputStream, byte[], byte[])}. This
     * method buffers the message and leaves the input stream open.
     *
     * @param source stream containing exactly one message, ending at EOF
     * @param iv the IV used to encrypt the message
     * @param key the AES key
     * @param maxCiphertextBytes maximum input size in bytes, including the tag
     * @return plaintext after successful authentication
     * @throws IOException if reading fails
     * @throws CryptoNotValidException if the message exceeds the limit or decryption fails
     * @throws IllegalArgumentException if the IV, key, or size limit is invalid
     */
    public byte[] decryptAuthenticated(InputStream source, byte[] iv, byte[] key, int maxCiphertextBytes)
            throws IOException, CryptoNotValidException {
        if (maxCiphertextBytes <= 0 || maxCiphertextBytes == Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Ciphertext size limit must be between 1 and Integer.MAX_VALUE - 1");
        }
        SymCryptor cryptor = getSymCryptor();
        cryptor.setIV(iv);
        cryptor.setKey(key);
        try {
            Cipher cipher = cryptor.getCipher(Cipher.DECRYPT_MODE);
            byte[] ciphertext = source.readNBytes(maxCiphertextBytes + 1);
            if (ciphertext.length > maxCiphertextBytes) {
                throw new CryptoNotValidException("Ciphertext exceeds configured size limit");
            }
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException ex) {
            throw new CryptoNotValidException("AES-GCM decryption or authentication failed", ex);
        }
    }

    /**
     * @deprecated Use {@link #decryptAuthenticated(InputStream, byte[], byte[], int)}
     * for authenticated decryption. A cipher input stream can suppress authentication failures.
     */
    @Deprecated
    public CipherInputStream getCipherInputStream(InputStream source ,byte[] IV, byte[] key ) throws CryptoNotValidException {
        SymCryptor sc = getSymCryptor();
        sc.setIV(IV);
        sc.setKey(key);
        try {
            Cipher c = sc.getCipher(Cipher.DECRYPT_MODE);
            return new CipherInputStream(source, c);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException ex) {
           throw new CryptoNotValidException("Can not create cipher", ex);
        }
    }
}
