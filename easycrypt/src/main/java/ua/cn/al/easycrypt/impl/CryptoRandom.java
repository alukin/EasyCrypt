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

import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

/** Creates a provider-backed SP 800-90A DRBG for cryptographic operations. */
public final class CryptoRandom {
    private CryptoRandom() {
    }

    public static SecureRandom create() {
        var parameters = DrbgParameters.instantiation(256, DrbgParameters.Capability.RESEED_ONLY, null);
        try {
            return SecureRandom.getInstance("DRBG", parameters);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("A JCA DRBG with 256-bit security strength is required", ex);
        }
    }
}
