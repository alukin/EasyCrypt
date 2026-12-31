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
package ua.cn.al.easycrypt.impl;

import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.KeyReader;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Enumeration;

import ua.cn.al.easycrypt.CryptoNotValidException;
import java.security.spec.X509EncodedKeySpec;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reads keys in various formats and returns in the form acceptable by EasyCrypt
 *
 * @author Oleksiy Lukin alukin@gmail.com
 */
public class KeyReaderImpl implements KeyReader {

    private static final Logger log = LoggerFactory.getLogger(KeyReaderImpl.class);

    @Override
    public PublicKey extractPublicKeyFromX509(X509Certificate c) throws CertificateException, CryptoNotValidException {

        PublicKey pubKey = c.getPublicKey();
        if (pubKey instanceof RSAPublicKey) {
            RSAPublicKey pk = (RSAPublicKey) pubKey;
            return pk;
        } else if (pubKey instanceof ECPublicKey) {
            // We have an EC public key, it is good
            ECPublicKey ecpk = (ECPublicKey) pubKey;
            return ecpk;
        } else if (pubKey != null && "X.509".equalsIgnoreCase(pubKey.getFormat())
                && usesMlDsa65(SubjectPublicKeyInfo.getInstance(pubKey.getEncoded()).getAlgorithm())) {
            return pubKey;
        } else {
            throw new CryptoNotValidException("Unsupported certificate public key algorithm");
        }
    }

    @Override
    public PrivateKey readPrivateKeyPEM(InputStream input) throws IOException {
        Reader rdr = new InputStreamReader(input);
        Object obj = new PEMParser(rdr).readObject();
        PrivateKeyInfo parsed;
        if (obj instanceof PEMKeyPair) {
            PEMKeyPair kp = (PEMKeyPair) obj;
            parsed = kp.getPrivateKeyInfo();
        } else if (obj instanceof PrivateKeyInfo) {
            parsed = (PrivateKeyInfo) obj;
        } else {
            parsed = null;
        }
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
        PrivateKey key = converter.getPrivateKey(parsed);
        return key;
    }

    @Override
    public PrivateKey readPrivateKeyPEM(InputStream input, String pvtKeyPassword) throws IOException {

        if (pvtKeyPassword == null || pvtKeyPassword.isEmpty()) {
            return readPrivateKeyPEM(input);
        }
        return readPrivateKeyPKCS8(input, pvtKeyPassword);
    }

    @Override
    public PrivateKey readPrivateKeyPKCS8(InputStream input, String password) {
        PrivateKey pk = null;
        try {
            InputStreamReader reader = new InputStreamReader(input);
            PEMParser pemParser = new PEMParser(reader);
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            Object object = pemParser.readObject();
            if (object instanceof PKCS8EncryptedPrivateKeyInfo) {
                PKCS8EncryptedPrivateKeyInfo eki = (PKCS8EncryptedPrivateKeyInfo) object;
                InputDecryptorProvider decProv = new JceOpenSSLPKCS8DecryptorProviderBuilder().build(password.toCharArray());                
                pk = converter.getPrivateKey(eki.decryptPrivateKeyInfo(decProv));
            } else if (object instanceof PEMKeyPair) {
                PEMKeyPair kp = (PEMKeyPair) object;
                PrivateKeyInfo parsed = kp.getPrivateKeyInfo();
                pk = converter.getPrivateKey(parsed);
            } else {
                log.debug("Stream does not contain PKCS#8 key");
            }
        } catch (IOException | PKCSException |OperatorCreationException ex) {
            log.error("Can not read PKCS#8 private key: {}", ex.getMessage());
            System.out.println("==="+ex.getMessage());
        } finally {
            try {
                input.close();
            } catch (IOException ex) {
            }
        }
        return pk;
    }

    @Override
    public PrivateKey readPrivateKeyPKCS12(String PKCS12filePath, String password, String keyPassword, String alias) throws KeyStoreException, IOException, FileNotFoundException, NoSuchAlgorithmException, CertificateException, UnrecoverableKeyException {
        KeyPair kp = readPKCS12File(PKCS12filePath, password, alias);
        return kp.getPrivate();
    }

    @Override
    public PublicKey readPublicKeyPKCS12(String PKCS12filePath, String password, String alias) throws KeyStoreException, IOException, FileNotFoundException, NoSuchAlgorithmException, CertificateException, UnrecoverableKeyException {
        KeyPair kp = readPKCS12File(PKCS12filePath, password, alias);
        return kp.getPublic();
    }

    @Override
    public KeyPair readPKCS12File(String path, String password, String alias) throws KeyStoreException, FileNotFoundException, IOException, NoSuchAlgorithmException, CertificateException, UnrecoverableKeyException {
        KeyStore ks = KeyStore.getInstance("PKCS12", CryptoConfig.getProvider());
        FileInputStream fis = new FileInputStream(path);
        ks.load(fis, password.toCharArray());

        Enumeration aliasEnum = ks.aliases();

        Key key = null;
        Certificate cert = null;
        KeyPair kp = null;
        while (aliasEnum.hasMoreElements()) {
            String keyName = (String) aliasEnum.nextElement();
            if (keyName.compareToIgnoreCase(alias) == 0) {
                key = ks.getKey(keyName, password.toCharArray());
                cert = ks.getCertificate(keyName);
                kp = new KeyPair(cert.getPublicKey(), (PrivateKey) key);
            }
        }

        return kp;
    }

    public static X509Certificate getCertFromPKCS12File(String path, String password, String alias) throws KeyStoreException, FileNotFoundException, IOException, NoSuchAlgorithmException, CertificateException {
        X509Certificate c = null;
        KeyStore p12 = KeyStore.getInstance("PKCS12", CryptoConfig.getProvider());
        p12.load(new FileInputStream(path), password.toCharArray());
        Enumeration e = p12.aliases();
        while (e.hasMoreElements()) {
            String calias = (String) e.nextElement();
            if (alias.compareTo(calias) == 0) {
                c = (X509Certificate) p12.getCertificate(alias);
                Principal subject = c.getSubjectX500Principal();
                String[] subjectArray = subject.toString().split(",");
                for (String s : subjectArray) {
                    String[] str = s.trim().split("=");
                    String key = str[0];
                    String value = str[1];
                    log.debug("{} - {}", key, value);
                }
                break;
            }
        }
        return c;
    }

    @Override
    public X509Certificate readX509CertPEMorDER(InputStream is) {
        X509Certificate cert = null;
        try {
            CertificateFactory fact = CertificateFactory.getInstance("X.509", CryptoConfig.getProvider());
            cert = (X509Certificate) fact.generateCertificate(is);
        } catch (CertificateException ex) {
            log.error("Can not read X.509 certificate", ex);
        }
        return cert;
    }

    /**
     * Reads public key from most standard and compatible representation (ASN.1
     * in X509) Compatible with OpenSSL.
     *
     * @param keyBytes bytes of public key
     * @return re-constructed public key
     * @throws ua.cn.al.easycrypt.CryptoNotValidException
     */
    @Override
    public PublicKey deserializePublicKey(byte[] keyBytes) throws CryptoNotValidException {
        try {
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            var algorithm = SubjectPublicKeyInfo.getInstance(keyBytes).getAlgorithm();
            KeyFactory kf = keyFactory(algorithm);
            return kf.generatePublic(spec);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException | IllegalArgumentException ex) {
            throw new CryptoNotValidException("Unsupported or invalid public key", ex);
        }
    }

    /**
     * Reads private key from most standard and compatible representation (ASN.1
     * in PKSC#8) Compatible with OpenSSL.
     *
     * @param keyBytes bytes of private key
     * @return re-constructed private key
     * @throws ua.cn.al.easycrypt.CryptoNotValidException
     */
    @Override
    public PrivateKey deserializePrivateKey(byte[] keyBytes) throws CryptoNotValidException {
        try {
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            var algorithm = PrivateKeyInfo.getInstance(keyBytes).getPrivateKeyAlgorithm();
            KeyFactory kf = keyFactory(algorithm);
            return kf.generatePrivate(spec);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException | IllegalArgumentException ex) {
            throw new CryptoNotValidException("Unsupported or invalid private key", ex);
        }
    }

    private static KeyFactory keyFactory(AlgorithmIdentifier algorithm)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        if (NISTObjectIdentifiers.id_ml_dsa_65.equals(algorithm.getAlgorithm())) {
            if (!usesMlDsa65(algorithm)) {
                throw new InvalidKeySpecException("ML-DSA-65 parameters must be absent in the key encoding");
            }
            return KeyFactory.getInstance(CryptoConfig.ML_DSA_65, CryptoConfig.getProvider());
        }
        return KeyFactory.getInstance("ECDSA", CryptoConfig.getProvider());
    }

    private static boolean usesMlDsa65(AlgorithmIdentifier algorithm) {
        return NISTObjectIdentifiers.id_ml_dsa_65.equals(algorithm.getAlgorithm()) && algorithm.getParameters() == null;
    }

}
