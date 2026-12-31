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

package ua.cn.al.easycrypt.csr;

import java.io.IOException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Date;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/**
 *
 * @author alukin@gmail.com
 */
public interface X509CertOperations {

    X509Certificate createSelfSignedX509v3(KeyPair kp, CertificateRequestData certData) throws IOException;
    
    X509Certificate createSelfSignedX509v3(KeyPair kp, CertificateRequestData certData, Date validityBegin, Date validityEnd) throws IOException;

    PKCS10CertificationRequest createX509CertificateRequest(KeyPair kp, CertificateRequestData certData, boolean allowCertSign, String challengePassword) throws IOException;

    /**
     * Issues an end-entity signing certificate after verifying the CSR signature
     * and the issuer key. The caller authorizes the requested subject before
     * issuance. The certificate uses an issuer-controlled signing key usage and
     * omits extensions requested by the CSR.
     *
     * @return the issued certificate, or null if issuance fails
     */
    X509Certificate signCert(PKCS10CertificationRequest req, X509Certificate caCert, PrivateKey caKey, Date validityBegin, Date validityEnd);
    
}
