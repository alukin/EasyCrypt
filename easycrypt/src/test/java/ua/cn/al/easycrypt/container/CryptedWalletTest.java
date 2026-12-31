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

package ua.cn.al.easycrypt.container;

import ua.cn.al.easycrypt.impl.NotRandom;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import ua.cn.al.easycrypt.TestBase;

/**
 *
 * @author Oleksiy Lukin alukin@gmail.com
 */
public class CryptedWalletTest extends TestBase {
    private static String OUT_WALLET_FILE = "testdata/out/WalletTest.bin";
    private static NotRandom nr = new NotRandom();
    private static byte[] NR_SEED={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,33,24,25,26,27,28,29,30,31};
    private byte[] salt = {1,2,3,4,5,6,7,8,9,10,11,12};
    byte[] openData = "1234567890".getBytes();
            
    public CryptedWalletTest() {
    }
    
    @BeforeAll
    public static void setUpClass() {
        TestBase.mkdirs(OUT_WALLET_FILE);
        nr.setSeed(NR_SEED);
    }
    
    @AfterAll
    public static void tearDownClass() {
    }
    
    @BeforeEach
    public void setUp() {
    }
    
    @AfterEach
    public void tearDown() {
    }
    
    private void addTestData(CryptedWallet w){
       int N_REC=8;
       for(Integer i = 0; i<N_REC; i++){
          DataRecord dr = new DataRecord();
          dr.alias="rec"+i.toString();
          dr.data=Integer.toString(i,16);
          dr.encoding="HEX";
          KeyRecord kr = new KeyRecord();
          kr.alias=dr.alias;
          kr.keyType=KeyTypes.OTHER;
          kr.publicKey=Long.toHexString(i);
          w.addData(dr);
          w.addKey(kr);
       }      
    }

    /**
     * Test of saveFile method, of class CryptedWallet.
     */
    @Test
    public void testSaveThenOpenFile() throws Exception {
        System.out.println("saveFThenOpenile");
        String path = OUT_WALLET_FILE;
        CryptedWallet instance = new CryptedWallet();
        instance.setOpenData(openData);
        addTestData(instance);
        byte[] key = instance.keyFromPassPhrase("123", NR_SEED);
        instance.saveFile(path, key, salt);
        CryptedWallet instance2 = new CryptedWallet();
        instance2.openFile(path, key);
        String alias = "rec1";
        String d1 = instance.getData(alias).data;
        String d2 = instance2.getData(alias).data;
        assertEquals(d1, d2);
        byte[] od1 = instance.getOpenData();
        byte[] od2 = instance2.getOpenData();
        assertArrayEquals(od1, od2);
        CryptedContainer c = new CryptedContainer();
        byte[] od3 = c.readOpenDataOnly(new FileInputStream(path));
        assertArrayEquals(od1, od3);
    }


    /**
     * Test of keyFromPassPhrase method, of class CryptedWallet.
     */
    @Test
    public void testKeyFromPassPhrase() throws Exception {
        System.out.println("keyFromPassPhrase");
        String passPhrase = "123";
        CryptedWallet instance = new CryptedWallet();
        byte[] expResult = Hex.decode("e6afb6334d9eea8ed2e4985a6ed217984cb030df73be279ee8714a69c520611a");
        byte[] result = instance.keyFromPassPhrase(passPhrase, salt);
        assertArrayEquals(expResult, result);
    }

    @Test
    void opensWalletWrittenWithTheHistoricalPassphraseDerivation() throws Exception {
        // Produced by 4db7b3b with BC 1.86 and the historical 16-iteration API.
        var wallet = new GenericWallet<>(new LinkedHashMap<String, String>());
        byte[] key = wallet.keyFromPassPhrase("fixture passphrase", "wallet-test-salt".getBytes(UTF_8));
        wallet.openFile("testdata/compat/wallet-legacy.bin", key);
        assertEquals(Map.of("record", "legacy"), wallet.getWallet());
        assertArrayEquals("wallet fixture".getBytes(UTF_8), wallet.getOpenData());
    }

    @Test
    void newWalletWritesUseFreshIvPrefixesInTheExistingFormat() throws Exception {
        byte[] key = new byte[32];
        var writer = new GenericWallet<>(new LinkedHashMap<>(Map.of("record", "new")));
        writer.setOpenData(openData);
        byte[] first = saveWallet(writer, key);
        byte[] second = saveWallet(writer, key);
        byte[] third = saveWallet(writer, key);
        int prefixStart = CryptedContainer.MAGIC_SIZE;
        int prefixEnd = prefixStart + CryptedContainer.SALT_SIZE;
        assertArrayEquals(CryptedContainer.FILE_MAGIC, Arrays.copyOf(first, prefixStart));
        byte[] firstPrefix = Arrays.copyOfRange(first, prefixStart, prefixEnd);
        assertTrue(!Arrays.equals(firstPrefix, Arrays.copyOfRange(second, prefixStart, prefixEnd))
                || !Arrays.equals(firstPrefix, Arrays.copyOfRange(third, prefixStart, prefixEnd)));
        assertArrayEquals(new byte[4], Arrays.copyOfRange(first, prefixEnd, prefixEnd + 4));

        var reader = new GenericWallet<>(new LinkedHashMap<String, String>());
        reader.readOpenData(new ByteArrayInputStream(first));
        assertArrayEquals(openData, reader.getOpenData());
        byte[] publishedIv = reader.getContainerIV();
        reader.openStream(new ByteArrayInputStream(first), key);
        assertArrayEquals(publishedIv, reader.getContainerIV());
        assertEquals(writer.getWallet(), reader.getWallet());
    }

    private byte[] saveWallet(GenericWallet<?> wallet, byte[] key) throws Exception {
        var out = new ByteArrayOutputStream();
        wallet.saveStream(out, key);
        return out.toByteArray();
    }

    /**
     * Test of addData method, of class CryptedWallet.
     */
    @Test
    public void testAddThernGetData() {
        System.out.println("addData");
        DataRecord dr = null;
        CryptedWallet instance = new CryptedWallet();
        instance.addData(dr);
        // TODO review the generated test code and remove the default call to fail.
        //fail("The test case is a prototype.");
    }

    /**
     * Test of addKey method, of class CryptedWallet.
     */
    @Test
    public void testAddThenGetKey() {
        System.out.println("addKey");
        KeyRecord kr = null;
        CryptedWallet instance = new CryptedWallet();
        instance.addKey(kr);
        // TODO review the generated test code and remove the default call to fail.
        //fail("The test case is a prototype.");
    }

}
