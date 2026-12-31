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
package ua.cn.al.easycrypt.examples;

import ua.cn.al.easycrypt.AsymKeysHolder;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoFactory;
import java.security.KeyPairGenerator;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Encrypts to an ML-KEM-768 recipient and verifies an ML-DSA-65 sender signature.
 *
 * @author Oleksiy Lukin alukin@gmail.com
 */
public class Introduction {

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) throws Exception {
        CryptoFactory factory = CryptoFactory.newInstance();
        var signingFactory = CryptoFactory.newInstance(CryptoConfig.createMlDsa65());
        var alice = signingFactory.getKeyGenerator().generateKeys();
        var bob = KeyPairGenerator.getInstance("ML-KEM-768", CryptoConfig.getProvider()).generateKeyPair();
        var issuer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var authority = PostQuantumExample.createIssuerCertificate(issuer);
        var recipient = PostQuantumExample.issueRecipientCertificate(authority, issuer.getPrivate(),
                bob.getPublic(), "urn:easycrypt:example:bob");
        PostQuantumExample.validateTestChain(recipient, authority);

        var cryptor = factory.getPostQuantumCryptor();
        var signer = signingFactory.getCryptoSiganture();
        signer.setKeys(new AsymKeysHolder(alice.getPublic(), alice.getPrivate(), null));
        byte[] envelope = cryptor.encrypt("Hello, Bob! Howdy?".getBytes(UTF_8), recipient);
        byte[] signature = signer.sign(envelope);

        var verifier = signingFactory.getCryptoSiganture();
        verifier.setKeys(new AsymKeysHolder(null, null, alice.getPublic()));
        if (!verifier.verify(envelope, signature)) {
            throw new IllegalStateException("Could not verify Alice's signature");
        }
        byte[] plaintext = cryptor.decrypt(envelope, recipient, bob.getPrivate());
        System.out.println("Bob verified Alice's signature and decrypted her message.");
        System.out.println(new String(plaintext, UTF_8));
    }

}
