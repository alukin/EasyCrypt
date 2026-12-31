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

package ua.cn.al.easycrypt;

import java.security.NoSuchAlgorithmException;
import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;

/**
 * Interface to symmetric crypto routines
 *
 * @author Oleksiy Lukin alukin@gmail.com
 * REFERENCES: [1]
 * https://tools.ietf.org/rfc/rfc5288.txt AES Galois Counter Mode (GCM) Cipher
 * Suites for TLS [2] https://tools.ietf.org/html/draft-ietf-tls-tls13-28 TLS
 * 1.3 draft [3] https://tools.ietf.org/html/rfc5246 TLS 1.2 [4]
 * https://tools.ietf.org/html/rfc5116 An Interface and Algorithms for
 * Authenticated Encryption [5] https://tools.ietf.org/html/rfc4106 The Use of
 * Galois/Counter Mode (GCM) in IPsec Encapsulating Security Payload (ESP) [6]
 * https://tools.ietf.org/html/rfc7748 Elliptic Curves for Security
 */
public interface SymCryptor extends Cryptor {

    /**
     * Set key for AES/GCM which is used for symmetrical encryption.
     *
     * @param key then 128 or 256 bits of key   0x67, 0xba, 0x05, 0x10, 0x26, 0x2a, 0xe4, 0x87, 0xd7, 0x37, 0xee, 0x62,
    0x98, 0xf7, 0x7e, 0x0c
     * @throws CryptoNotValidException, IllegalArgumentException
     */
    void setKey(byte[] key) throws CryptoNotValidException;

    /**
     *
     * Sets the initialization vector used by the low-level cipher. Message
     * encryption normally generates and stores its own full IV.
     *
     * @param IV the configured IV length, 12 bytes by default
     */
    void setIV(byte[] IV);

    /**
     * 12 bytes of salt + nounce
     *
     * @return IV consisting of salt and nounce
     */
    byte[] getIV();

    /**
     * Set 4 bytes of salt, fixed part of GCM IV
     *
     * @param salt 4 bytes array
     */
    void setSalt(byte[] salt);

    /**
     * Sets the variable part of the GCM IV for low-level use.
     *
     * @param explicit_nonce the configured variable part, normally 8 bytes,
     * or null to generate a fresh IV using the selected message mode
     * @throws ua.cn.al.easycrypt.CryptoNotValidException
     */
    void setNonce(byte[] explicit_nonce) throws CryptoNotValidException;

    /**
     * get 8 bytes of variable part of GCM IV
     *
     * @return b 8 bytes array
     */
    byte[] getNonce();
    /**
     * get 4 bytes of salt (part of IV)
     * @return 4 bytes of salt
     */
    public byte[] getSalt();
    
    /**
     * Selects whether the full IV travels in the encrypted message. This is
     * enabled by default. To read historical messages whose IV prefix was
     * stored out of band, supply the original prefix via {@link #setSalt(byte[])}.
     * @param b true for a full transmitted IV, false for the historical mode
     */
    public void saltInMessage(boolean b);

    /**
     * Get cipher in encrypt or decrypt mode. Keys should be already set.
     * It is not intended to external use, but may be used if programmers know how 
     * to work with ciphers
     * For encryption, supply a fresh IV for every invocation with the same key.
     * @param mode Cipher.ENCRYPT_MODE or Cipher.DECRYPT_MODE
     * @return ready to use cipher
     */
    public Cipher getCipher(int mode)throws NoSuchAlgorithmException, NoSuchPaddingException, CryptoNotValidException;
}
