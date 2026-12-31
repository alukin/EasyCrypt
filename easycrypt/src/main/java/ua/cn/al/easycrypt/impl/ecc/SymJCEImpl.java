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

package ua.cn.al.easycrypt.impl.ecc;

import ua.cn.al.easycrypt.CryptoParams;
import ua.cn.al.easycrypt.dataformat.AEADPlain;
import ua.cn.al.easycrypt.dataformat.AEADCiphered;
import ua.cn.al.easycrypt.CryptoNotValidException;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.*;
import java.util.Arrays;
import lombok.extern.slf4j.Slf4j;
import ua.cn.al.easycrypt.SymCryptor;
import ua.cn.al.easycrypt.dataformat.Ciphered;
import ua.cn.al.easycrypt.impl.CryptoRandom;

/**
 *
 * @author Oleksiy Lukin alukin@gmail.com
 */
@Slf4j
public class SymJCEImpl implements SymCryptor {

    private static final SecureRandom random = CryptoRandom.create();
    private boolean saltInMessage = true;
    private SecretKeySpec symmetricKey;

    private final byte[] gcmIV;
    private final byte[] configuredSalt;

    private final CryptoParams params;

    public SymJCEImpl(CryptoParams params) {
        this.params = params;
        gcmIV = new byte[params.getAesIvLen()];
        configuredSalt = new byte[params.getAesGcmSaltLen()];
    }

    /**
     * Set key for symmetric cipher
     *
     * @param key 128 or 256 bits key
     * @throws CryptoNotValidException
     */
    @Override
    public void setKey(byte[] key) throws CryptoNotValidException {
        if (key == null || !((key.length == 128 / 8) || (key.length == 256 / 8))) {
            throw new IllegalArgumentException("Key length must be exactly 16 or 32 or bytes long");
        }
        symmetricKey = new SecretKeySpec(key, "AES");
    }

    @Override
    public void setIV(byte[] iv) {
        if (iv == null || iv.length != gcmIV.length) {
            throw new IllegalArgumentException("IV must be exactly " + gcmIV.length + " bytes");
        }
        System.arraycopy(iv, 0, gcmIV, 0, gcmIV.length);
        System.arraycopy(iv, 0, configuredSalt, 0, configuredSalt.length);
    }

    @Override
    public byte[] getIV() {
        return Arrays.copyOf(gcmIV, gcmIV.length);
    }

    @Override
    public void setSalt(byte[] salt) {
        if (salt == null || salt.length != params.getAesGcmSaltLen()) {
            throw new IllegalArgumentException("Salt must be exactly " + params.getAesGcmSaltLen() + " bytes");
        }
        System.arraycopy(salt, 0, gcmIV, 0, configuredSalt.length);
        System.arraycopy(salt, 0, configuredSalt, 0, configuredSalt.length);
    }

    @Override
    public byte[] getSalt() {
        return Arrays.copyOfRange(gcmIV, 0, params.getAesGcmSaltLen());
    }

    @Override
    public void setNonce(byte[] explicitNonce) throws CryptoNotValidException {
        if (explicitNonce == null) {
            generateNonce();
            return;
        }
        if (explicitNonce.length != params.getAesGcmNonceLen()) {
            throw new IllegalArgumentException("Nonce must be exactly " + params.getAesGcmNonceLen() + " bytes");
        }
        ByteBuffer.wrap(gcmIV).position(params.getAesGcmSaltLen()).put(explicitNonce);
    }

    private void generateNonce() {
        if (saltInMessage) {
            random.nextBytes(gcmIV);
            return;
        }
        System.arraycopy(configuredSalt, 0, gcmIV, 0, configuredSalt.length);
        byte[] nonce = new byte[params.getAesGcmNonceLen()];
        random.nextBytes(nonce);
        ByteBuffer.wrap(gcmIV).position(params.getAesGcmSaltLen()).put(nonce);
    }

    @Override
    public byte[] getNonce() {
        return Arrays.copyOfRange(gcmIV, params.getAesGcmSaltLen(), params.getAesGcmSaltLen() + params.getAesGcmNonceLen());
    }

    @Override
    public byte[] encrypt(byte[] plain) throws CryptoNotValidException {
        //TODO: avoid data copy, use ByteBuffer somehow
        try {
            generateNonce();
            Cipher blockCipherSym = getCipher(Cipher.ENCRYPT_MODE);
            byte[] encrypted = new byte[blockCipherSym.getOutputSize(plain.length)];
            int updateSize = blockCipherSym.update(plain, 0, plain.length, encrypted);
            blockCipherSym.doFinal(encrypted, updateSize);
            Ciphered cmsg = new Ciphered();
            cmsg.encrypted = encrypted;
            if (saltInMessage) {
                cmsg.setIV(gcmIV);
            } else {
                cmsg.setExplicitNonce(getNonce());
            }
            return cmsg.toBytes();
        } catch (ShortBufferException | IllegalBlockSizeException | BadPaddingException
                | NoSuchAlgorithmException| NoSuchPaddingException  ex) {
            log.warn("Symmatric encryption error", ex);
            throw new CryptoNotValidException(ex.getMessage(), ex);
        }
    }

    @Override
    public byte[] decrypt(byte[] ciphered) throws CryptoNotValidException {
        Ciphered cmsg = Ciphered.fromBytes(ciphered);
        return decryptMessage(cmsg.getIV(), cmsg.encrypted, null);
    }

    @Override
    public AEADCiphered encryptWithAEAData(byte[] plain, byte[] aeadata) throws CryptoNotValidException {
        try {
            generateNonce();
            AEADCiphered msg = new AEADCiphered(params);
            Cipher blockCipherSym = getCipher(Cipher.ENCRYPT_MODE);
            if (aeadata != null) {
                blockCipherSym.updateAAD(aeadata);
                msg.aatext = aeadata;
            }
            msg.encrypted = new byte[blockCipherSym.getOutputSize(plain.length)];
            int updateSize = blockCipherSym.update(plain, 0, plain.length, msg.encrypted);
            blockCipherSym.doFinal(msg.encrypted, updateSize);

            if (saltInMessage) {
                msg.setIV(gcmIV);
            } else {
                msg.setExplicitNonce(getNonce());
            }
            return msg;
        } catch (ShortBufferException | IllegalBlockSizeException | NoSuchPaddingException | BadPaddingException | NoSuchAlgorithmException ex) {
            log.warn("AEAD Encryption error", ex);
            throw new CryptoNotValidException(ex.getMessage(), ex);
        }
    }

    @Override
    public AEADPlain decryptWithAEAData(byte[] message) throws CryptoNotValidException {
        AEADCiphered msg = AEADCiphered.fromBytes(message, params);
        AEADPlain res = new AEADPlain();
        res.decrypted = decryptMessage(msg.getIV(), msg.encrypted, msg.aatext);
        res.plain = msg.aatext;
        res.hmacOk = true;
        return res;
    }

    private byte[] decryptMessage(byte[] iv, byte[] encrypted, byte[] aad) throws CryptoNotValidException {
        if (iv.length != gcmIV.length) {
            throw new CryptoNotValidException("Unexpected AES-GCM message IV length");
        }
        try {
            System.arraycopy(iv, 0, gcmIV, 0, gcmIV.length);
            int saltLength = configuredSalt.length;
            if (saltInMessage) {
                try {
                    return authenticate(encrypted, aad);
                } catch (AEADBadTagException ex) {
                    byte[] zeroPrefix = new byte[saltLength];
                    if (Arrays.equals(configuredSalt, zeroPrefix)
                            || !Arrays.equals(iv, 0, saltLength, zeroPrefix, 0, saltLength)) {
                        throw ex;
                    }
                }
            }
            // Historical messages left the separately supplied prefix zeroed in the frame.
            System.arraycopy(configuredSalt, 0, gcmIV, 0, saltLength);
            return authenticate(encrypted, aad);
        } catch (GeneralSecurityException ex) {
            throw new CryptoNotValidException("AES-GCM decryption or authentication failed", ex);
        }
    }

    private byte[] authenticate(byte[] encrypted, byte[] aad) throws GeneralSecurityException, CryptoNotValidException {
        Cipher cipher = getCipher(Cipher.DECRYPT_MODE);
        if (aad != null) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(encrypted);
    }

    @Override
    public void saltInMessage(boolean b) {
        saltInMessage = b;
    }

    @Override
    public Cipher getCipher(int mode) throws NoSuchAlgorithmException, NoSuchPaddingException, CryptoNotValidException {
        if (symmetricKey == null) {
            throw new CryptoNotValidException("AES key has not been set");
        }
        Cipher blockCipherSym = Cipher.getInstance(params.getSymCipher());
        GCMParameterSpec gcmParameterSpecSym = new GCMParameterSpec(params.getGcmAuthTagLenBits(), gcmIV);
        try {
            blockCipherSym.init(mode, symmetricKey, gcmParameterSpecSym);
        } catch (InvalidKeyException | InvalidAlgorithmParameterException ex) {
            throw new CryptoNotValidException("Can not initialize AES-GCM cipher", ex);
        }
        return blockCipherSym;
    }

}
