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


import ua.cn.al.easycrypt.impl.CryptoSignatureImpl;
import ua.cn.al.easycrypt.impl.KeyReaderImpl;
import ua.cn.al.easycrypt.impl.rsa.AsymCryptorRSAImpl;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 *
 * @author Oleksiy Lukin alukin@gmail.com
 * @author Serhiy Lymar serhiy.lymar@gmail.com 
*/
public class AsymCryptoRSATest extends TestBase {

    private static KeyPair kpAlice;
    private static KeyPair kpBob;
    private static final String PLAIN_FILE = "testdata/input/lorem_ipsum.txt";
    private static final String SIGNATURE_ALICE_FILE = "testdata/out/rsa_encrypt_asym_test_signature_alice.bin";
    private static final String OUT_FILE_ENCRYPT_ASYM_ALICE = "testdata/out/rsa_encrypt_asym_test.bin";
    
    private static final String CERT_1="testdata/cert-rsa/cert_1.pem";
    private static final String KEY_1_NP="testdata/cert-rsa/key_1_nopass.pem";
    private static final String CERT_2="testdata/cert-rsa/cert_2.pem";
    private static final String KEY_2_NP="testdata/cert-rsa/key_2_nopass.pem";
    
    private static final int RSA_KEY_LEN = 4096;
    
    private static AsymKeysHolder khA;
    private static AsymKeysHolder khB;
    
    private static final CryptoParams params = CryptoConfig.createRSAn(RSA_KEY_LEN);
    
    public AsymCryptoRSATest() {
    }

    private static ByteBuffer readFromFile(String fileName, int size) throws IOException {
        FileChannel fChan;
        Long fSize;
        ByteBuffer mBuf;
        fChan = new FileInputStream(fileName).getChannel();
        fSize = fChan.size();
        if(size>fSize.intValue()){
            size=fSize.intValue();
        }
        mBuf = ByteBuffer.allocate(size);
        fChan.read(mBuf);
        fChan.close();
        mBuf.rewind();
        return mBuf;
    }

    @BeforeAll
    public static void setUpClass() {
        try {
            mkdirs(OUT_FILE_ENCRYPT_ASYM_ALICE);
            System.out.println("Reading certificates and keys for asymmetric crypto tests");
            KeyReaderImpl kr = new KeyReaderImpl();
            X509Certificate test1_cert = kr.readX509CertPEMorDER(new FileInputStream(CERT_1));
            PrivateKey test1_priv = kr.readPrivateKeyPEM(new FileInputStream(KEY_1_NP));
            kpAlice = new KeyPair(kr.extractPublicKeyFromX509(test1_cert), test1_priv);

            X509Certificate test2_cert = kr.readX509CertPEMorDER(new FileInputStream(CERT_2));
            PrivateKey test2_priv = kr.readPrivateKeyPEM(new FileInputStream(KEY_2_NP));
            kpBob = new KeyPair(kr.extractPublicKeyFromX509(test2_cert), test2_priv);
            
            khA = new AsymKeysHolder(kpAlice.getPublic(), kpAlice.getPrivate(), kpBob.getPublic());
            khB = new AsymKeysHolder(kpBob.getPublic(), kpBob.getPrivate(), kpAlice.getPublic());
            
        } catch (IOException | CertificateException | CryptoNotValidException ex) {
            fail("Can not read public or private key files",ex);
        }

    }

    @Test
    public void testSign() throws Exception {
        System.out.println("tesing signing");

        CryptoSignature instance1 = new CryptoSignatureImpl(params);
        instance1.setKeys(khA);

        CryptoSignature instance2 = new CryptoSignatureImpl(params);
        instance2.setKeys(khB);
        ByteBuffer plain = readFromFile(PLAIN_FILE,Integer.MAX_VALUE);
        byte[] signature = instance1.sign(plain.array());
        boolean res = instance2.verify(plain.array(), signature);
        ByteBuffer sb = ByteBuffer.wrap(signature);
        
        writeToFile(sb, SIGNATURE_ALICE_FILE);
        
        assertTrue(res);
    }
    
    /**
     * Test of encryptAsymmetricIES method with RSA
     */
    
    
    @Test
    public void testEncryptAsymmetricIES() throws Exception {
        System.out.println("encryptAsymmetric");
        //size of message to encrypt is limited by key lenght with RSA 
        int keyLenBytes = khA.getOurPublicKey().getEncoded().length-38; // 38 bytes is ASN.1 encoded types
        int maxMessageSize = keyLenBytes-11; // RSA limitations 
        ByteBuffer plain = readFromFile(PLAIN_FILE, maxMessageSize); 

        AsymCryptor instance1 = new AsymCryptorRSAImpl(params);
        instance1.setKeys(khA);
        byte[] encrypted = instance1.encrypt(plain.array());
        ByteBuffer eb = ByteBuffer.wrap(encrypted);
        
        writeToFile(eb,OUT_FILE_ENCRYPT_ASYM_ALICE );
        
        AsymCryptor instance2 = new AsymCryptorRSAImpl(params);
        instance2.setKeys(khB);
        byte[] decrypted = instance2.decrypt(encrypted);

        
        assertArrayEquals(plain.array(), decrypted);
    }

    @Test
    public void testHybridEncryptionHandlesLargePayloadAndDetectsTampering() throws Exception {
        byte[] plain = new byte[128 * 1024];
        new java.security.SecureRandom().nextBytes(plain);

        CryptoFactory factory = CryptoFactory.newInstance(params);
        RsaHybridCryptor encryptor = factory.getRsaHybridCryptor();
        encryptor.setKeys(khA);
        byte[] envelope = encryptor.encryptHybrid(plain);

        RsaHybridCryptor decryptor = factory.getRsaHybridCryptor();
        decryptor.setKeys(khB);
        assertArrayEquals(plain, decryptor.decryptHybrid(envelope));

        envelope[4]++;
        assertThrows(CryptoNotValidException.class, () -> decryptor.decryptHybrid(envelope));
    }

    @Test
    public void testLegacyRsaEncryptionRejectsOversizedPlaintext() throws Exception {
        AsymCryptorRSAImpl encryptor = new AsymCryptorRSAImpl(params);
        encryptor.setKeys(khA);
        assertThrows(CryptoNotValidException.class, () -> encryptor.encrypt(new byte[502]));
    }

    @Test
    void decryptsRsaCiphertextsWrittenByThePreviousRelease() throws Exception {
        // Produced by 4db7b3b with BC 1.86 and the cert_2.pem fixture.
        byte[] plaintext = "EasyCrypt RSA compatibility fixture".getBytes(UTF_8);
        CryptoFactory factory = CryptoFactory.newInstance(params);
        AsymCryptor legacy = factory.getAsymCryptor();
        legacy.setKeys(khB);
        assertThrows(CryptoNotValidException.class, () -> legacy.encrypt(plaintext));
        assertArrayEquals(plaintext, legacy.decrypt(Files.readAllBytes(
                Path.of("testdata/compat/rsa-pkcs1-v1_5.bin"))));

        RsaHybridCryptor hybrid = factory.getRsaHybridCryptor();
        hybrid.setKeys(khB);
        assertArrayEquals(plaintext, hybrid.decryptHybrid(Files.readAllBytes(
                Path.of("testdata/compat/rsa-hybrid-v1.bin"))));
    }

    @Test
    void hybridRsaRequiresAnRsaFactoryAndARecipientKeyOfAtLeast2048Bits() throws Exception {
        assertThrows(CryptoNotValidException.class, CryptoFactory.newInstance()::getRsaHybridCryptor);
        var generator = java.security.KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        RsaHybridCryptor hybrid = CryptoFactory.newInstance(params).getRsaHybridCryptor();
        hybrid.setKeys(new AsymKeysHolder(null, null, generator.generateKeyPair().getPublic()));
        assertThrows(CryptoNotValidException.class, () -> hybrid.encryptHybrid(new byte[1]));
    }

    @Test
    void canGenerateRsaKeysForTheHybridFactory() throws Exception {
        var factory = CryptoFactory.newInstance(CryptoConfig.createRSAn(2048));
        var keys = factory.getKeyGenerator().generateKeys();
        var publicKey = (RSAPublicKey) keys.getPublic();
        assertEquals(2048, publicKey.getModulus().bitLength());
        var cryptor = factory.getRsaHybridCryptor();
        cryptor.setKeys(new AsymKeysHolder(publicKey, keys.getPrivate(), publicKey));
        byte[] plaintext = {1, 2, 3};
        assertArrayEquals(plaintext, cryptor.decryptHybrid(cryptor.encryptHybrid(plaintext)));
    }
}
