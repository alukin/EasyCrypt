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

package ua.cn.al.easycrypt.impl.csr;

import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoParams;
import ua.cn.al.easycrypt.csr.CertificateRequestData;
import ua.cn.al.easycrypt.csr.X509CertOperations;
import ua.cn.al.easycrypt.impl.CryptoRandom;
import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.GregorianCalendar;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 *
 * @author alukin@gmail.com
 */
public class X509CertOperationsImpl implements X509CertOperations {

    private final CryptoParams params;
    private static final Logger log = LoggerFactory.getLogger(X509CertOperationsImpl.class);
    private static final SecureRandom RANDOM = CryptoRandom.create();

    public X509CertOperationsImpl(CryptoParams params) {
        this.params = params;
    }

    @Override
    public PKCS10CertificationRequest createX509CertificateRequest(KeyPair kp, CertificateRequestData certData, boolean allowCertSign, String challengePassword) throws IOException {
        PKCS10CertificationRequest certRequest = null;
        PKCS10CertificationRequestBuilder requestBuilder = new JcaPKCS10CertificationRequestBuilder(certData.getSubject(), kp.getPublic());
        requestBuilder.setLeaveOffEmptyAttributes(true);
        Extensions requested = certData.getExtensions();
        if (usesMlDsa65(SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()))) {
            requested = signingExtensions(requested, allowCertSign);
        }
        if (requested != null) {
            requestBuilder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, requested);
        }
        if (challengePassword != null && !challengePassword.isEmpty()) {
            DERPrintableString password = new DERPrintableString(challengePassword);
            requestBuilder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword, password);
        }
        try {
            ContentSigner cs = createSigner(kp.getPrivate());
            certRequest = requestBuilder.build(cs);
        } catch (OperatorCreationException ex) {
            log.error("Can not create content signer", ex);
        }
        return certRequest;
    }

    @Override
    public X509Certificate createSelfSignedX509v3(KeyPair kp, CertificateRequestData certData, Date validityBegin, Date validityEnd) throws IOException {
        X509Certificate cert = null;
        SubjectPublicKeyInfo subPubKeyInfo = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
        X509v3CertificateBuilder certBuilder = new X509v3CertificateBuilder(certData.getSubject(),
                newSerial(),
                validityBegin,
                validityEnd,
                certData.getSubject(),
                subPubKeyInfo);
        Extensions exts = certData.getExtensions();
        try {
            if (usesMlDsa65(subPubKeyInfo)) {
                BasicConstraints constraints = exts == null ? null : BasicConstraints.fromExtensions(exts);
                exts = signingExtensions(exts, constraints != null && constraints.isCA());
                var ids = new JcaX509ExtensionUtils();
                certBuilder.addExtension(Extension.subjectKeyIdentifier, false, ids.createSubjectKeyIdentifier(subPubKeyInfo));
            }
            if (exts != null) {
                for (ASN1ObjectIdentifier oid : exts.getExtensionOIDs()) {
                    certBuilder.addExtension(exts.getExtension(oid));
                }
            }
            X509Certificate signed = buildCertificate(certBuilder, kp.getPrivate());
            signed.verify(kp.getPublic());
            cert = signed;
        } catch (GeneralSecurityException | OperatorCreationException ex) {
            log.error("Can not create content signer", ex);
        }
        return cert;
    }

    @Override
    public X509Certificate createSelfSignedX509v3(KeyPair kp, CertificateRequestData certData) throws IOException {
        // hour ago
        GregorianCalendar validityBeginDate = new GregorianCalendar();
        validityBeginDate.add(GregorianCalendar.HOUR, -1);
        // in 2 years
        GregorianCalendar validityEndDate = new GregorianCalendar();
        validityEndDate.add(GregorianCalendar.YEAR, 2);
        return createSelfSignedX509v3(kp, certData, validityBeginDate.getTime(), validityEndDate.getTime());
    }
    
    @Override
    public X509Certificate signCert(PKCS10CertificationRequest req, X509Certificate caCert, PrivateKey caKey, Date validityBegin, Date validityEnd) {
        if (req == null || caCert == null || caKey == null || validityBegin == null || validityEnd == null
                || !validityBegin.before(validityEnd) || caCert.getBasicConstraints() < 0) {
            return null;
        }
        boolean[] usage = caCert.getKeyUsage();
        if (usage != null && (usage.length <= 5 || !usage[5])) {
            return null;
        }
        try {
            caCert.checkValidity(validityBegin);
            caCert.checkValidity(validityEnd);
            SubjectPublicKeyInfo subjectKey = req.getSubjectPublicKeyInfo();
            var verifier = new JcaContentVerifierProviderBuilder().setProvider(CryptoConfig.getProvider());
            if (req.getSubject().getRDNs().length == 0 || !req.isSignatureValid(verifier.build(subjectKey))) {
                return null;
            }
            X500Name issuer = X500Name.getInstance(caCert.getSubjectX500Principal().getEncoded());
            var builder = new X509v3CertificateBuilder(issuer, newSerial(), validityBegin, validityEnd,
                    req.getSubject(), subjectKey);
            var ids = new JcaX509ExtensionUtils();
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            builder.addExtension(Extension.subjectKeyIdentifier, false, ids.createSubjectKeyIdentifier(subjectKey));
            builder.addExtension(Extension.authorityKeyIdentifier, false, ids.createAuthorityKeyIdentifier(caCert));
            X509Certificate issued = buildCertificate(builder, caKey);
            issued.verify(caCert.getPublicKey());
            return issued;
        } catch (GeneralSecurityException | OperatorCreationException | PKCSException | IOException ex) {
            log.warn("Certificate issuance failed", ex);
            return null;
        }
    }

    private static Extensions signingExtensions(Extensions requested, boolean isCa) throws IOException {
        var extensions = new ExtensionsGenerator();
        if (requested != null) {
            for (ASN1ObjectIdentifier oid : requested.getExtensionOIDs()) {
                if (!Extension.basicConstraints.equals(oid) && !Extension.keyUsage.equals(oid)
                        && !(isCa && Extension.extendedKeyUsage.equals(oid))) {
                    extensions.addExtension(requested.getExtension(oid));
                }
            }
        }
        extensions.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        int usage = isCa ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature;
        extensions.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        return extensions.generate();
    }

    private static boolean usesMlDsa65(SubjectPublicKeyInfo publicKey) {
        return NISTObjectIdentifiers.id_ml_dsa_65.equals(publicKey.getAlgorithm().getAlgorithm());
    }

    private static BigInteger newSerial() {
        return new BigInteger(159, RANDOM).setBit(158);
    }

    private X509Certificate buildCertificate(X509v3CertificateBuilder builder, PrivateKey key)
            throws OperatorCreationException, CertificateException {
        X509CertificateHolder holder = builder.build(createSigner(key));
        var converter = new JcaX509CertificateConverter();
        if (!CryptoConfig.ML_DSA_65.equals(params.getSignatureAlgorythm())) {
            converter.setProvider(CryptoConfig.getProvider());
        }
        return converter.getCertificate(holder);
    }

    private ContentSigner createSigner(PrivateKey key) throws OperatorCreationException {
        var builder = new JcaContentSignerBuilder(params.getSignatureAlgorythm()).setSecureRandom(RANDOM);
        if (!CryptoConfig.ML_DSA_65.equals(params.getSignatureAlgorythm())) {
            builder.setProvider(CryptoConfig.getProvider());
        }
        return builder.build(key);
    }

}
