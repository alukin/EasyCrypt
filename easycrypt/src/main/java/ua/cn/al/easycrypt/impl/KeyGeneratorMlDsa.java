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
package ua.cn.al.easycrypt.impl;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoNotValidException;
import ua.cn.al.easycrypt.CryptoParams;

/** Key generation for the pure ML-DSA-65 signing profile. */
public final class KeyGeneratorMlDsa extends AbstractKeyGenerator {

    public KeyGeneratorMlDsa(CryptoParams params) {
        super(params);
    }

    @Override
    public KeyPair generateKeys() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(CryptoConfig.ML_DSA_65);
            generator.initialize(NamedParameterSpec.ML_DSA_65, sr);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("ML-DSA-65 key generation is unavailable", ex);
        }
    }

    @Override
    public KeyPair generateKeys(String secretPhrase, byte[] salt) throws CryptoNotValidException {
        throw new CryptoNotValidException("Use random key generation for ML-DSA-65 signing keys");
    }

    @Override
    public PublicKey createPublicKeyFromBytes(byte[] bytes) {
        try {
            return KeyFactory.getInstance(CryptoConfig.ML_DSA_65).generatePublic(new X509EncodedKeySpec(bytes));
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("Expected an ML-DSA-65 SubjectPublicKeyInfo", ex);
        }
    }
}
