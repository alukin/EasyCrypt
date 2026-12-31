/*
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation, version 2
 * of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 */

package ua.cn.al.easycrypt.identity.cert;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.security.PrivateKey;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Assertions;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoFactory;
import ua.cn.al.easycrypt.identity.handler.IdValidatorImpl;
import ua.cn.al.easycrypt.identity.handler.ThisActorIdHandlerImpl;


/**
 * @author alukin@gmail.com
 */
public class CertSignTest {

    private static final org.slf4j.Logger log = LoggerFactory.getLogger(CertSignTest.class);
    static ExtCert acert;
    static ExtCert sscert;
    static PrivateKey pvtKey;
    static ExtCert caCert;
    
    public CertSignTest() {
    }

    @BeforeAll
    public static void setUpClass() {
        System.out.println("Reading test certificates and keys");
        try (InputStream is = Thread.currentThread().getContextClassLoader().getResourceAsStream("test_cert.pem")) {
            sscert = CertKeyPersistence.loadCertPEMFromStream(is);
        } catch (IOException ex) {
            log.error("Can not load test certificate ", ex);
        } catch (CertException ex) {
            log.error("can not parse test certificate", ex);
        }        
        try (InputStream is = Thread.currentThread().getContextClassLoader().getResourceAsStream("test2_cert.pem")) {
            acert = CertKeyPersistence.loadCertPEMFromStream(is);
        } catch (IOException ex) {
            log.error("Can not load test certificate ", ex);
        } catch (CertException ex) {
            log.error("can not parse test certificate", ex);
        }
        try (InputStream is = Thread.currentThread().getContextClassLoader().getResourceAsStream("test2_pvtkey.pem")) {
            pvtKey = CertKeyPersistence.loadPvtKey(is,"");
        } catch (IOException ex) {
            log.error("Can not load test certificate ", ex);
        } catch (CertException ex) {
            log.error("can not parse test certificate", ex);
        }  
        try (InputStream is = Thread.currentThread().getContextClassLoader().getResourceAsStream("CA_cert.pem")) {
            caCert = CertKeyPersistence.loadCertPEMFromStream(is);
        } catch (IOException ex) {
            log.error("Can not load test certificate ", ex);
        } catch (CertException ex) {
            log.error("can not parse test certificate", ex);
        }        
    }
    
    @Test
    public void testCASign() {
        CertAttributes signer_attr = acert.getIssuerAttrinutes();
        CertAttributes cert_attr_ca = caCert.getSubjectAttrinutes();
        //is signed by CA? verify, for instance, e-mail
        Assertions.assertEquals(signer_attr.geteMail(), cert_attr_ca.geteMail(), "CA is not the signer of cert according to e-mail");
        //verify signature
        Assertions.assertTrue(acert.isSignedBy(caCert.getCertificate()),"Cert is not signed by this CA");   
    }

    
    @Test
    public void testSelfSigned(){
        CertAttributes cert_attr = sscert.getSubjectAttrinutes();
        CertAttributes signer_attr = sscert.getIssuerAttrinutes();
        Assertions.assertEquals(signer_attr.geteMail(), cert_attr.geteMail(), "Cert is not self-signed");
        Assertions.assertTrue(sscert.isSignedBy(sscert.getCertificate()),"Cert is not self-signed");         
    }

    @Test
    public void testPrivateKeyMatchesCertificate() {
        Assertions.assertTrue(acert.checkKeys(pvtKey));
        Assertions.assertFalse(sscert.checkKeys(pvtKey));
        Assertions.assertFalse(acert.checkKeys(null));
    }

    @Test
    public void testIssuerNameMustMatchSignerCertificate() {
        Assertions.assertFalse(acert.isSignedBy(sscert.getCertificate()));
        Assertions.assertFalse(acert.isSignedBy(null));
    }

    @Test
    void signsAndVerifiesWithAnOptInMlDsaIdentity() throws Exception {
        var factory = CryptoFactory.newInstance(CryptoConfig.createMlDsa65());
        var request = new ExtCSR(factory);
        request.setCN("ML-DSA signing identity");
        Assertions.assertFalse(request.getPemPKCS10().isEmpty());
        var pem = new ByteArrayInputStream(request.getPrivateKeyPEM().getBytes(StandardCharsets.US_ASCII));
        var requestKey = factory.getKeyReader().readPrivateKeyPEM(pem, null);

        var actor = new ThisActorIdHandlerImpl();
        var identity = actor.generateSelfSignedCert(request);
        Assertions.assertNotNull(identity);
        var cert = new ExtCert(identity.getCert());
        Assertions.assertTrue(cert.isSelfSigned());
        Assertions.assertTrue(cert.checkKeys(requestKey));
        Assertions.assertFalse(cert.checkKeys(pvtKey));
        Assertions.assertEquals(-1, identity.getCert().getBasicConstraints());
        Assertions.assertTrue(identity.getCert().getKeyUsage()[0]);

        byte[] message = "post-quantum identity".getBytes(StandardCharsets.UTF_8);
        var verifier = new IdValidatorImpl();
        Assertions.assertTrue(verifier.verifySignedData(identity.getCert(), message, actor.sign(message)));
    }

    @Test
    void verifiesTheHistoricalP521IdentityAndCertificateWithinItsValidityPeriod() throws Exception {
        var endEntity = acert.getCertificate();
        var trust = new PKIXParameters(Set.of(new TrustAnchor(caCert.getCertificate(), null)));
        trust.setDate(Date.from(endEntity.getNotBefore().toInstant().plusSeconds(60)));
        trust.setRevocationEnabled(false);
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(endEntity));
        CertPathValidator.getInstance("PKIX").validate(path, trust);

        var actor = new ThisActorIdHandlerImpl(acert, pvtKey);
        byte[] message = "historical identity".getBytes(StandardCharsets.UTF_8);
        Assertions.assertTrue(new IdValidatorImpl().verifySignedData(endEntity, message, actor.sign(message)));
    }
}
