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

/**
 * EasyCrypt version 1 envelopes using RSA-OAEP with SHA-256 and AES-256-GCM.
 */
public interface RsaHybridCryptor {

    /** Configures the recipient public key for encryption or the local private key for decryption. */
    void setKeys(AsymKeysHolder keys);

    /** Encrypts up to 64 MiB for an RSA recipient with a modulus of at least 2048 bits. */
    byte[] encryptHybrid(byte[] plaintext) throws CryptoNotValidException;

    /** Authenticates and decrypts a version 1 envelope. */
    byte[] decryptHybrid(byte[] envelope) throws CryptoNotValidException;
}
