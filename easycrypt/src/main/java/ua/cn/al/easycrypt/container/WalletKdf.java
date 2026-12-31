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
package ua.cn.al.easycrypt.container;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import ua.cn.al.easycrypt.CryptoNotValidException;
import ua.cn.al.easycrypt.impl.CryptoRandom;
import ua.cn.al.easycrypt.impl.Pbkdf2;

/** Authenticated metadata for the passphrase wallet format. */
final class WalletKdf {
    static final int DEFAULT_ITERATIONS = 600_000;
    static final int MAX_ITERATIONS = 2_000_000;
    private static final byte VERSION = 1;
    private static final byte PBKDF2_HMAC_SHA256 = 1;
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int KEY_BITS = 256;
    private static final int SALT_BYTES = 16;
    private static final int HEADER_BYTES = 2 + Integer.BYTES + SALT_BYTES;
    private static final SecureRandom RANDOM = CryptoRandom.create();

    private final int iterations;
    private final byte[] salt;

    private WalletKdf(int iterations, byte[] salt) {
        this.iterations = iterations;
        this.salt = salt;
    }

    static WalletKdf generate(int iterations) throws CryptoNotValidException {
        validateIterations(iterations);
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        return new WalletKdf(iterations, salt);
    }

    static WalletKdf read(byte[] associatedData) throws CryptoNotValidException {
        if (associatedData.length < HEADER_BYTES) {
            throw new CryptoNotValidException("Truncated wallet KDF metadata");
        }
        var header = ByteBuffer.wrap(associatedData);
        if (header.get() != VERSION) {
            throw new CryptoNotValidException("Unsupported passphrase wallet version");
        }
        if (header.get() != PBKDF2_HMAC_SHA256) {
            throw new CryptoNotValidException("Unsupported wallet key derivation algorithm");
        }
        int iterations = header.getInt();
        validateIterations(iterations);
        byte[] salt = new byte[SALT_BYTES];
        header.get(salt);
        return new WalletKdf(iterations, salt);
    }

    byte[] associatedData(byte[] openData) {
        return ByteBuffer.allocate(HEADER_BYTES + openData.length)
                .put(VERSION).put(PBKDF2_HMAC_SHA256).putInt(iterations).put(salt).put(openData)
                .array();
    }

    static byte[] openData(byte[] associatedData) {
        return Arrays.copyOfRange(associatedData, HEADER_BYTES, associatedData.length);
    }

    byte[] deriveKey(char[] passphrase) throws CryptoNotValidException {
        if (passphrase == null || passphrase.length == 0) {
            throw new CryptoNotValidException("Wallet passphrase must not be null or empty");
        }
        return Pbkdf2.derive(passphrase, salt, iterations, KEY_BITS, ALGORITHM);
    }

    private static void validateIterations(int iterations) throws CryptoNotValidException {
        if (iterations < DEFAULT_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new CryptoNotValidException("Wallet KDF iterations must be between "
                    + DEFAULT_ITERATIONS + " and " + MAX_ITERATIONS);
        }
    }
}
