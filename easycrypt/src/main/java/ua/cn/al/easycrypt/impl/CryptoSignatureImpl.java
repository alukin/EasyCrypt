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

package ua.cn.al.easycrypt.impl;

import ua.cn.al.easycrypt.AsymKeysHolder;
import ua.cn.al.easycrypt.CryptoConfig;
import ua.cn.al.easycrypt.CryptoNotValidException;
import ua.cn.al.easycrypt.CryptoParams;
import ua.cn.al.easycrypt.CryptoSignature;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequenceGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Common implementation of signature for all crypto systems supported by the library
 *
 * @author alukin@gmail.com
 */
public class CryptoSignatureImpl implements CryptoSignature {
    private static final Logger log = LoggerFactory.getLogger(CryptoSignatureImpl.class);
    private static final SecureRandom RANDOM = CryptoRandom.create();

    protected PrivateKey privateKey;
    protected PublicKey ourPublicKey;
    protected PublicKey theirPublicKey;
    protected final CryptoParams params;
    protected Signature signature;

    public CryptoSignatureImpl(CryptoParams params) {
        this.params = Objects.requireNonNull(params);
    }

    @Override
    public void setTheirPublicKey(PublicKey pk) {
        theirPublicKey = pk;
    }

    @Override
    public void setPrivateKey(PrivateKey pk) {
        privateKey = pk;
    }

    @Override
    public void setKeys(AsymKeysHolder keys) {
        this.ourPublicKey = keys.getOurPublicKey();
        this.privateKey = keys.getPrivateKey();
        this.theirPublicKey = keys.getTheirPublicKey();
    }

    @Override
    public byte[] sign(byte[] message) throws CryptoNotValidException {
        try {
            signature = Signature.getInstance(params.getSignatureAlgorythm());
            signature.initSign(privateKey, RANDOM);
            signature.update(message);
            return signature.sign();
        } catch (InvalidKeyException | SignatureException | NoSuchAlgorithmException ex) {
            log.error("Signing error", ex);
            throw new CryptoNotValidException("Signing error", ex);
        }
    }

    @Override
    public boolean verify(byte[] message, byte[] signature) {
        try {
            this.signature = Signature.getInstance(params.getSignatureAlgorythm());
            this.signature.initVerify(theirPublicKey);
            this.signature.update(message);
            return this.signature.verify(signature);
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException ex) {
            log.warn("Signature check exception", ex);
        }
        return false;
    }


    public byte[] add2BeginningOfArray(byte[] elements, byte element) {
        byte[] newArray = Arrays.copyOf(elements, elements.length + 1);
        newArray[0] = element;
        System.arraycopy(elements, 0, newArray, 1, elements.length);
        return newArray;
    }

    private static ASN1Primitive toAsn1Primitive(byte[] data) throws Exception {
        try (ByteArrayInputStream inStream = new ByteArrayInputStream(data);
             ASN1InputStream asnInputStream = new ASN1InputStream(inStream);) {
            return asnInputStream.readObject();
        }
    }

    @Override
    public byte[] signPlain(byte[] message) throws CryptoNotValidException {
        byte[] asn1result = sign(message);
        if (CryptoConfig.ML_DSA_65.equals(params.getSignatureAlgorythm())) {
            return asn1result;
        }
        byte[] plainResult;

        List<BigInteger> dsInts = new ArrayList<>();
        ASN1Primitive asn1;
        try {
            asn1 = toAsn1Primitive(asn1result);

            if (asn1 instanceof ASN1Sequence) {
                ASN1Sequence asn1Sequence = (ASN1Sequence) asn1;
                ASN1Encodable[] asn1Encodables = asn1Sequence.toArray();
                for (ASN1Encodable asn1Encodable : asn1Encodables) {
                    ASN1Primitive asn1Primitive = asn1Encodable.toASN1Primitive();
                    if (asn1Primitive instanceof ASN1Integer) {
                        ASN1Integer asn1Integer = (ASN1Integer) asn1Primitive;
                        BigInteger integer = asn1Integer.getValue();
                        dsInts.add(integer);
                    }
                }
            }
        } catch (Exception ex) {
            log.error(ex.getMessage());
            throw new CryptoNotValidException("ASN1 signature creation error", ex);
        }

        byte[] r = dsInts.get(0).toByteArray();
        byte[] s = dsInts.get(1).toByteArray();

        if (r.length < 66) {
            while (r.length != 66) {
                r = add2BeginningOfArray(r, (byte) 0);
            }
        }

        if (s.length < 66) {
            while (s.length != 66) {
                s = add2BeginningOfArray(s, (byte) 0);
            }
        }

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        try {
            outputStream.write(r);
            outputStream.write(s);
        } catch (IOException ex) {
            log.error(ex.getMessage());
        }

        plainResult = outputStream.toByteArray();

        return plainResult;
    }

    @Override
    public boolean verifyPlain(byte[] message, byte[] signature) {
        if (CryptoConfig.ML_DSA_65.equals(params.getSignatureAlgorythm())) {
            return verify(message, signature);
        }

        if (signature.length != 132) {
            return false;
        }

        byte[] r = Arrays.copyOfRange(signature, 0, 66);
        byte[] s = Arrays.copyOfRange(signature, 66, 132);

        BigInteger _r = new BigInteger(r);
        BigInteger _s = new BigInteger(s);

        byte[] asnSignature = null;

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DERSequenceGenerator seq;
        try {
            seq = new DERSequenceGenerator(baos);
            seq.addObject(new ASN1Integer(_r.toByteArray()));
            seq.addObject(new ASN1Integer(_s.toByteArray()));
            seq.close();
            asnSignature = baos.toByteArray();
        } catch (IOException ex) {
            log.warn("Signature check, DER generation exception", ex);
            return false;
        }

        try {
            this.signature = Signature.getInstance(params.getSignatureAlgorythm());
            this.signature.initVerify(theirPublicKey);
            this.signature.update(message);
            return this.signature.verify(asnSignature);
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException ex) {
            log.warn("Signature check exception", ex);
        }

        return false;
    }

}
