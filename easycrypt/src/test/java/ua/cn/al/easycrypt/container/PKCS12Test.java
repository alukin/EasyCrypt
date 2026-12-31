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

package ua.cn.al.easycrypt.container;

import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoNotValidException;
import ua.cn.al.easycrypt.CryptoParams;
import ua.cn.al.easycrypt.KeyWriter;
import ua.cn.al.easycrypt.csr.CertificateRequestData;
import ua.cn.al.easycrypt.csr.X509CertOperations;
import ua.cn.al.easycrypt.impl.ecc.KeyGeneratorEC;
import ua.cn.al.easycrypt.impl.KeyWriterImpl;
import ua.cn.al.easycrypt.impl.csr.X509CertOperationsImpl;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.AuthenticatedSafe;
import org.bouncycastle.asn1.pkcs.EncryptedData;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PBMAC1Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.Pfx;
import org.bouncycastle.asn1.pkcs.SafeBag;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

/**
 *
 * @author Oleksiy Lukin alukin@gmail.com
 */
public class PKCS12Test {
    private static final String pathToKeyStore="tesKeyStore.p12";
    private static final String ksAlias="test";
    private static final String ksPassword="test";
    private static final String pvtKeyPassword="keypass";
    private static byte[] pvtKey;
    public PKCS12Test() {
    }
    
    @BeforeAll
    public static void setUpClass() {

            Properties p = new Properties();
            p.put("subject.CN","test.cn.ua");
            p.put("subject.O","OleksiyLukin");
            p.put("subject.OU","FB-cn");
            p.put("subject.L","Chernigiv");
            p.put("subject.C","UA");
            p.put("subject.emailAddress","test@al.cn.ua");
            p.put("subject.SERIALNUMBER","0001f1fcf82d132f9bb018ca6738a19f");
            p.put("subject.UID","0002da0e32e07b61c9f0251fe627a9c");
            p.put("subject.BusinessCategory","00032da0e32e07b61c9f0251fe627a9c");
            p.put("subject.DN","00042da0e32e07b61c9f0251fe627a9c");
            p.put("attribute.subjaltnames.registeredid","1.3.6.78.91.235");
            p.put("attribute.subjaltnames.dnsname","test.al.cn.ua");
            p.put("attribute.subjaltnames.ipaddress","192.168.15.5");
            CertificateRequestData cd = CertificateRequestData.fromProperty(p, CertificateRequestData.CSRType.HOST);
        try {            
            cd.processCertData(true);
            CryptoParams params = CryptoConfig.createDefaultParams();
            KeyGeneratorEC kg = new KeyGeneratorEC(params);
            KeyPair kp = kg.generateKeys();
            pvtKey=kp.getPrivate().getEncoded();
            X509CertOperations certOps = new X509CertOperationsImpl(params);
            X509Certificate cert = certOps.createSelfSignedX509v3(kp, cd);
            KeyWriter kw = new KeyWriterImpl();
            PKCS12KeyStore ks = new PKCS12KeyStore();
            assertTrue(ks.createOrOpenKeyStore(pathToKeyStore, ksPassword));
            ks.addPrivateKey(kp.getPrivate(), ksAlias, pvtKeyPassword, cert, cert);
            assertTrue(ks.save(pathToKeyStore,ksPassword));
        } catch (CryptoNotValidException | IOException ex) {
            fail(ex.toString());
        }
    }
    
    @AfterAll
    public static void tearDownClass() {
        File f = new File(pathToKeyStore);
        f.delete();        
    }
    /**
     * Test of openKeyStore method, of class PKCS12.
     */
    @Test
    public void testOpenKeyStore() {
        System.out.println("openKeyStore");
        PKCS12KeyStore instance = new PKCS12KeyStore();
        boolean expResult = true;
        boolean result = instance.openKeyStore(pathToKeyStore, ksPassword);
        assertEquals(expResult, result);
    }

    @Test
    public void testRepeatedOpenReplacesEntriesAndFailuresClearState() {
        PKCS12KeyStore instance = new PKCS12KeyStore();
        assertTrue(instance.openKeyStore(pathToKeyStore, ksPassword));
        int aliasCount = instance.getAliases().size();
        assertTrue(instance.openKeyStore(pathToKeyStore, ksPassword));
        assertEquals(aliasCount, instance.getAliases().size());
        assertFalse(instance.openKeyStore("missing-keystore.p12", ksPassword));
        assertTrue(instance.getAliases().isEmpty());
        assertNull(instance.getPrivateKey(ksAlias, pvtKeyPassword));
    }

    @Test
    public void testSaveFailureReturnsFalse() {
        PKCS12KeyStore instance = new PKCS12KeyStore();
        assertTrue(instance.openKeyStore(pathToKeyStore, ksPassword));
        assertFalse(instance.save("target", ksPassword));
    }

    @Test
    void savesLegacyKeyStoreWithAesAndPbmac1(@TempDir Path directory) throws Exception {
        var source = new PKCS12KeyStore();
        assertTrue(source.openKeyStore(pathToKeyStore, ksPassword));
        var legacy = KeyStore.getInstance("PKCS12-3DES-40RC2", CryptoConfig.getProvider());
        char[] password = ksPassword.toCharArray();
        legacy.load(null, password);
        legacy.setKeyEntry(ksAlias, source.getPrivateKey(ksAlias, pvtKeyPassword), password,
                new Certificate[]{source.getCertificates().getFirst()});
        Path oldFile = directory.resolve("legacy.p12");
        try (var out = Files.newOutputStream(oldFile)) {
            legacy.store(out, password);
        }

        assertTrue(source.openKeyStore(oldFile.toString(), ksPassword));
        Path newFile = directory.resolve("upgraded.p12");
        assertTrue(source.save(newFile.toString(), ksPassword));
        var pfx = Pfx.getInstance(Files.readAllBytes(newFile));
        var mac = pfx.getMacData().getMac().getAlgorithmId();
        assertEquals(PKCSObjectIdentifiers.id_PBMAC1, mac.getAlgorithm());
        var params = PBMAC1Params.getInstance(mac.getParameters());
        var kdf = PBKDF2Params.getInstance(params.getKeyDerivationFunc().getParameters());
        assertEquals(PKCSObjectIdentifiers.id_hmacWithSHA256, kdf.getPrf().getAlgorithm());
        assertEquals(CryptoParams.PBKDF2_ITERATIONS, kdf.getIterationCount().intValueExact());
        assertEquals(32, kdf.getSalt().length);
        assertEquals(PKCSObjectIdentifiers.id_hmacWithSHA256, params.getMessageAuthScheme().getAlgorithm());

        var safe = AuthenticatedSafe.getInstance(ASN1OctetString.getInstance(pfx.getAuthSafe().getContent()).getOctets());
        var entries = safe.getContentInfo();
        var keyBag = SafeBag.getInstance(ASN1Sequence.getInstance(
                ASN1OctetString.getInstance(entries[0].getContent()).getOctets()).getObjectAt(0));
        var keyProtection = PBES2Parameters.getInstance(
                EncryptedPrivateKeyInfo.getInstance(keyBag.getBagValue()).getEncryptionAlgorithm().getParameters());
        var certProtection = PBES2Parameters.getInstance(
                EncryptedData.getInstance(entries[1].getContent()).getEncryptionAlgorithm().getParameters());
        assertEquals(NISTObjectIdentifiers.id_aes256_CBC, keyProtection.getEncryptionScheme().getAlgorithm());
        assertEquals(NISTObjectIdentifiers.id_aes128_CBC, certProtection.getEncryptionScheme().getAlgorithm());

        var jdk = KeyStore.getInstance("PKCS12", "SUN");
        try (var input = Files.newInputStream(newFile)) {
            jdk.load(input, password);
        }
        assertArrayEquals(pvtKey, jdk.getKey(ksAlias, password).getEncoded());
    }


    /**
     * Test of getAliases method, of class PKCS12.
     */
    @Test
    public void testGetAliases() {
        System.out.println("getAliases");
        PKCS12KeyStore instance = new PKCS12KeyStore();
        boolean res = instance.openKeyStore(pathToKeyStore, ksPassword);
        assertEquals(res, true);
        List<String> expResult = new ArrayList<>();
        expResult.add("test");
        List<String> result = instance.getAliases();
        assertEquals(expResult.get(0), result.get(0));
    }

    /**
     * Test of getCertificates method, of class PKCS12.
     */
    @Test
    public void testGetCertificates() {
        System.out.println("getCertificates");
        PKCS12KeyStore instance = new PKCS12KeyStore();
        boolean res = instance.openKeyStore(pathToKeyStore, ksPassword);
        assertEquals(res, true);
        String expResult ="2.5.4.5=#13203030303166316663663832643133326639626230313863613637333861313966,UID=0002da0e32e07b61c9f0251fe627a9c,2.5.4.15=#0c203030303332646130653332653037623631633966303235316665363237613963,C=UA,1.2.840.113549.1.9.1=#160d7465737440616c2e636e2e7561,OU=FB-cn,O=OleksiyLukin,L=Chernigiv,CN=test.cn.ua,2.5.4.46=#13203030303432646130653332653037623631633966303235316665363237613963";
        List<Certificate> cl = instance.getCertificates();
        X509Certificate c = (X509Certificate) cl.get(0);
        //TODO: replace it, but names are important
        String cn = c.getSubjectX500Principal().getName();
        assertEquals(expResult, cn);
    }


    /**
     * Test of getPrivateKey method, of class PKCS12.
     */
    @Test
    public void testGetPrivateKey() {
        System.out.println("getPrivateKey");
        PKCS12KeyStore instance = new PKCS12KeyStore();
        boolean res = instance.openKeyStore(pathToKeyStore, ksPassword);
        assertEquals(res, true);
        PrivateKey result = instance.getPrivateKey(ksAlias, pvtKeyPassword);
        assertArrayEquals(pvtKey, result.getEncoded());
    }
    
}
