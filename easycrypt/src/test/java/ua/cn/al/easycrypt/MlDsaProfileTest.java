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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

import java.security.KeyPair;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.Test;
import ua.cn.al.easycrypt.csr.CertificateRequestData;

class MlDsaProfileTest {

    private static final String ML_DSA_65_OID = NISTObjectIdentifiers.id_ml_dsa_65.getId();
    private static final byte[] MESSAGE = "EasyCrypt signing profile".getBytes(UTF_8);

    @Test
    void signsWithMlDsa65AndReadsKeysInTheirStandardFormats() throws Exception {
        var factory = CryptoFactoryHelper.createFactory(CryptoConfig.CryptoSystem.ML_DSA_65);
        var generator = factory.getKeyGenerator();
        var keys = generator.generateKeys();
        assertEquals("SHA512withECDSA", CryptoFactory.newInstance().getCryptoParams().getSignatureAlgorythm());
        assertThrows(CryptoNotValidException.class, () -> generator.generateKeys("test", new byte[16]));
        assertThrows(CryptoNotValidException.class, factory::getAsymCryptor);

        var spki = SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded());
        assertEquals(ML_DSA_65_OID, spki.getAlgorithm().getAlgorithm().getId());
        assertNull(spki.getAlgorithm().getParameters());
        var reader = factory.getKeyReader();
        var publicKey = reader.deserializePublicKey(keys.getPublic().getEncoded());
        var privateKey = reader.deserializePrivateKey(keys.getPrivate().getEncoded());

        var signer = CryptoFactoryHelper.createFactory(ML_DSA_65_OID).getCryptoSiganture();
        signer.setPrivateKey(privateKey);
        byte[] signature = signer.sign(MESSAGE);
        assertEquals(3309, signature.length);
        byte[] plainSignature = signer.signPlain(MESSAGE);

        var jdk = Signature.getInstance(CryptoConfig.ML_DSA_65, "SUN");
        jdk.initVerify(keys.getPublic());
        jdk.update(MESSAGE);
        assertTrue(jdk.verify(signature));

        var verifier = CryptoFactoryHelper.createFactory(publicKey).getCryptoSiganture();
        verifier.setTheirPublicKey(publicKey);
        assertTrue(verifier.verifyPlain(MESSAGE, plainSignature));
        jdk.initSign(keys.getPrivate());
        jdk.update(MESSAGE);
        assertTrue(verifier.verify(MESSAGE, jdk.sign()));
        assertFalse(verifier.verify("wrong message".getBytes(UTF_8), signature));
        signature[0] ^= 1;
        assertFalse(verifier.verify(MESSAGE, signature));
    }

    @Test
    void issuesVerifiableSigningCertificatesAndKeepsTheP521ProfileWorking() throws Exception {
        var modern = CryptoFactory.newInstance(CryptoConfig.createMlDsa65());
        var classic = CryptoFactory.newInstance();
        verifyChain(modern, modern, ML_DSA_65_OID);
        verifyChain(modern, classic, ML_DSA_65_OID);
    }

    @Test
    void rejectsInvalidRequestsAndUnauthorizedIssuerKeys() throws Exception {
        var factory = CryptoFactory.newInstance(CryptoConfig.createMlDsa65());
        var ops = factory.getX509CertOperations();
        KeyPair rootKeys = factory.getKeyGenerator().generateKeys();
        KeyPair wrongKeys = factory.getKeyGenerator().generateKeys();
        Date start = Date.from(Instant.now().minusSeconds(60));
        Date end = Date.from(Instant.now().plusSeconds(600));
        var root = ops.createSelfSignedX509v3(rootKeys, subject("Root", true), start, end);
        var request = ops.createX509CertificateRequest(wrongKeys, subject("Signer", false), false, "");
        assertNotNull(root);
        assertNotNull(request);
        var raw = request.toASN1Structure();
        byte[] signature = raw.getSignature().getOctets();
        signature[0] ^= 1;
        var tampered = new PKCS10CertificationRequest(new CertificationRequest(raw.getCertificationRequestInfo(),
                raw.getSignatureAlgorithm(), new DERBitString(signature)));

        assertNull(ops.signCert(tampered, root, rootKeys.getPrivate(), root.getNotBefore(), root.getNotAfter()));
        assertNull(ops.signCert(request, root, wrongKeys.getPrivate(), root.getNotBefore(), root.getNotAfter()));
        assertNull(ops.signCert(request, root, rootKeys.getPrivate(), start, Date.from(end.toInstant().plusSeconds(10))));
        var nonCa = ops.createSelfSignedX509v3(rootKeys, subject("Leaf", false), start, end);
        assertNull(ops.signCert(request, nonCa, rootKeys.getPrivate(), start, end));
    }

    private static void verifyChain(CryptoFactory issuer, CryptoFactory subject, String signatureOid) throws Exception {
        Date start = Date.from(Instant.now().minusSeconds(60));
        Date end = Date.from(Instant.now().plusSeconds(600));
        KeyPair rootKeys = issuer.getKeyGenerator().generateKeys();
        KeyPair leafKeys = subject.getKeyGenerator().generateKeys();
        var issuerOps = issuer.getX509CertOperations();
        var root = issuerOps.createSelfSignedX509v3(rootKeys, subject("Root", true), start, end);
        assertNotNull(root);
        var requested = subject("Signer", true);
        requested.addProperty("attribute.subjaltnames.dnsname", "unchecked.example.test");
        requested.processCertData(true);
        var request = subject.getX509CertOperations().createX509CertificateRequest(leafKeys, requested, true, "");
        var leaf = issuerOps.signCert(request, root, rootKeys.getPrivate(), root.getNotBefore(), root.getNotAfter());

        assertNotNull(leaf);
        assertEquals(root.getSubjectX500Principal(), leaf.getIssuerX500Principal());
        assertEquals(signatureOid, leaf.getSigAlgOID());
        assertNull(leaf.getSigAlgParams());
        assertEquals(-1, leaf.getBasicConstraints());
        assertArrayEquals(new boolean[]{true, false, false, false, false, false, false, false, false},
                leaf.getKeyUsage());
        assertNull(leaf.getSubjectAlternativeNames());
        assertArrayEquals(leafKeys.getPublic().getEncoded(), leaf.getPublicKey().getEncoded());

        var javaCerts = CertificateFactory.getInstance("X.509", "SUN");
        var path = javaCerts.generateCertPath(List.of(leaf));
        var validation = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        validation.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX", "SUN").validate(path, validation);
        verifyMessage(subject, leafKeys, leaf);
    }

    private static void verifyMessage(CryptoFactory subject, KeyPair keys, X509Certificate certificate)
            throws Exception {
        var signer = subject.getCryptoSiganture();
        signer.setPrivateKey(keys.getPrivate());
        var verifier = CryptoFactoryHelper.createFactory(certificate).getCryptoSiganture();
        verifier.setTheirPublicKey(certificate.getPublicKey());
        assertTrue(verifier.verify(MESSAGE, signer.sign(MESSAGE)));
    }

    private static CertificateRequestData subject(String cn, boolean ca) throws Exception {
        var data = new CertificateRequestData();
        data.setSubjectAttribute("CN", cn);
        data.processCertData(ca);
        return data;
    }
}
