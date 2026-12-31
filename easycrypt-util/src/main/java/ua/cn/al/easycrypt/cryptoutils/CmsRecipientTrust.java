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
package ua.cn.al.easycrypt.cryptoutils;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import ua.cn.al.easycrypt.impl.cms.PostQuantumCms;

final class CmsRecipientTrust {

    private static final int KEY_ENCIPHERMENT_BIT = 2;
    private static final int CRL_SIGN_BIT = 6;

    private CmsRecipientTrust() {
    }

    static X509Certificate certificate(byte[] encoded) throws GeneralSecurityException {
        var certificates = CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(encoded));
        if (certificates.size() != 1) {
            throw new CertificateException("Expected exactly one X.509 certificate per file");
        }
        return (X509Certificate) certificates.iterator().next();
    }

    static X509CRL crl(byte[] encoded) throws GeneralSecurityException {
        var lists = CertificateFactory.getInstance("X.509").generateCRLs(new ByteArrayInputStream(encoded));
        if (lists.size() != 1) {
            throw new CertPathValidatorException("Expected exactly one X.509 CRL per file");
        }
        return (X509CRL) lists.iterator().next();
    }

    static void validate(List<X509Certificate> path, URI expectedUri, X509Certificate anchor,
            String fingerprint, List<X509CRL> crls) throws GeneralSecurityException {
        byte[] pinned = HexFormat.of().parseHex(fingerprint.replace(":", ""));
        byte[] actual = MessageDigest.getInstance("SHA-256").digest(anchor.getEncoded());
        if (!MessageDigest.isEqual(pinned, actual)) {
            throw new CertPathValidatorException("Trust anchor SHA-256 fingerprint does not match");
        }

        Date now = new Date();
        anchor.checkValidity(now);
        if (anchor.getBasicConstraints() < 0 || path.contains(anchor)) {
            throw new CertPathValidatorException("Supply a CA trust anchor separately from the recipient chain");
        }
        validateLeaf(path.getFirst(), expectedUri);
        var certPath = CertificateFactory.getInstance("X.509").generateCertPath(path);
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
        parameters.setDate(now);
        parameters.setRevocationEnabled(false); // Check only supplied, complete issuer CRLs below.
        CertPathValidator.getInstance("PKIX").validate(certPath, parameters);

        var byIssuer = new HashMap<X500Principal, X509CRL>();
        for (X509CRL crl : crls) {
            if (byIssuer.putIfAbsent(crl.getIssuerX500Principal(), crl) != null) {
                throw new CertPathValidatorException("Supply only the latest CRL for each issuing CA");
            }
        }
        for (int i = 0; i < path.size(); i++) {
            X509Certificate issuer = i == path.size() - 1 ? anchor : path.get(i + 1);
            checkRevocation(path.get(i), issuer, byIssuer.get(issuer.getSubjectX500Principal()), now);
        }
    }

    private static void validateLeaf(X509Certificate recipient, URI expectedUri) throws GeneralSecurityException {
        if (recipient.getBasicConstraints() >= 0 || !PostQuantumCms.hasRecipientKey(recipient)) {
            throw new CertPathValidatorException("Expected an ML-KEM-768 end-entity certificate");
        }
        Collection<List<?>> names = recipient.getSubjectAlternativeNames();
        if (!expectedUri.isAbsolute() || names == null || names.stream().noneMatch(name ->
                name.get(0).equals(GeneralName.uniformResourceIdentifier) && expectedUri.toASCIIString().equals(name.get(1)))) {
            throw new CertPathValidatorException("Recipient URI does not match the certificate");
        }
        boolean[] usage = recipient.getKeyUsage();
        if (usage == null || usage.length <= KEY_ENCIPHERMENT_BIT || !usage[KEY_ENCIPHERMENT_BIT]) {
            throw new CertPathValidatorException("The recipient certificate must permit key encipherment");
        }
        for (int bit = 0; bit < usage.length; bit++) {
            if (bit != KEY_ENCIPHERMENT_BIT && usage[bit]) {
                throw new CertPathValidatorException("ML-KEM certificates may only permit key encipherment");
            }
        }
    }

    private static void checkRevocation(X509Certificate certificate, X509Certificate issuer,
            X509CRL crl, Date now) throws GeneralSecurityException {
        if (crl == null || crl.getThisUpdate().after(now) || crl.getNextUpdate() == null
                || !crl.getNextUpdate().after(now)) {
            throw new CertPathValidatorException("A current CRL is required for issuer " + issuer.getSubjectX500Principal());
        }
        if (crl.hasUnsupportedCriticalExtension() || crl.getExtensionValue(Extension.deltaCRLIndicator.getId()) != null
                || crl.getExtensionValue(Extension.issuingDistributionPoint.getId()) != null) {
            throw new CertPathValidatorException("Only complete, unscoped issuer CRLs are supported");
        }
        boolean[] usage = issuer.getKeyUsage();
        if (usage != null && (usage.length <= CRL_SIGN_BIT || !usage[CRL_SIGN_BIT])) {
            throw new CertPathValidatorException("The issuer certificate does not permit CRL signing");
        }
        crl.verify(issuer.getPublicKey());
        if (crl.getRevokedCertificate(certificate) != null) {
            throw new CertPathValidatorException("Recipient or issuing certificate has been revoked", null, null,
                    -1, CertPathValidatorException.BasicReason.REVOKED);
        }
    }
}
