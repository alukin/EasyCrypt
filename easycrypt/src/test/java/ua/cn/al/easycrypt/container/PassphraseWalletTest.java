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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ua.cn.al.easycrypt.CryptoNotValidException;
import ua.cn.al.easycrypt.dataformat.AEADCiphered;

class PassphraseWalletTest {
    private static final byte[] OPEN_DATA = "wallet label".getBytes(UTF_8);
    private static final int FRAME_START = 4;
    private static final int METADATA_START = FRAME_START + 12 + 2 * Integer.BYTES;
    private static final int ITERATIONS_START = METADATA_START + 2;
    private static final int SALT_START = ITERATIONS_START + Integer.BYTES;
    private static final int OPEN_DATA_START = SALT_START + 16;
    private static final int CUSTOM_ITERATIONS = 650_000;

    @Test
    void restoresWalletUsingItsOwnParametersAndFreshSaltAndIv() throws Exception {
        var writer = writer();
        byte[] first = save(writer);
        byte[] second = save(writer);
        assertArrayEquals("ECWP".getBytes(UTF_8), Arrays.copyOf(first, FRAME_START));
        assertEquals(1, first[METADATA_START]);
        assertEquals(1, first[METADATA_START + 1]);
        assertEquals(CUSTOM_ITERATIONS, ByteBuffer.wrap(first, ITERATIONS_START, Integer.BYTES).getInt());
        assertFalse(Arrays.equals(first, SALT_START, OPEN_DATA_START, second, SALT_START, OPEN_DATA_START));
        assertFalse(Arrays.equals(first, FRAME_START, FRAME_START + 12, second, FRAME_START, FRAME_START + 12));

        var reader = reader();
        reader.readOpenData(new ByteArrayInputStream(first));
        assertArrayEquals(OPEN_DATA, reader.getOpenData());
        assertArrayEquals(Arrays.copyOfRange(first, FRAME_START, FRAME_START + 12), reader.getContainerIV());
        reader.openStreamWithPassphrase(new ByteArrayInputStream(first), passphrase());
        assertEquals(writer.getWallet(), reader.getWallet());
        assertArrayEquals(OPEN_DATA, reader.getOpenData());
    }

    @Test
    void rejectsWrongPassphrasesAndChangesToTheAuthenticatedHeaderOrPayload() throws Exception {
        byte[] saved = save(writer());
        var wallet = reader();
        assertThrows(CryptoNotValidException.class, () ->
                wallet.openStreamWithPassphrase(new ByteArrayInputStream(saved), "wrong password".toCharArray()));
        int[] altered = {METADATA_START, METADATA_START + 1, ITERATIONS_START + 3,
            SALT_START, OPEN_DATA_START, FRAME_START, saved.length - 1};
        for (int offset : altered) {
            byte[] changed = saved.clone();
            changed[offset] ^= 1;
            assertThrows(CryptoNotValidException.class, () -> open(wallet, changed), "byte " + offset);
            assertEquals(Map.of("previous", "state"), wallet.getWallet());
        }
        assertThrows(CryptoNotValidException.class, () -> wallet.openStream(new ByteArrayInputStream(saved), new byte[32]));
    }

    @Test
    void rejectsUnboundedWorkAndInvalidFramesBeforeDerivingAKey() throws Exception {
        byte[] saved = save(writer());
        var wallet = reader();
        for (int count : new int[]{Integer.MIN_VALUE, 599_999, 2_000_001, Integer.MAX_VALUE}) {
            byte[] changed = saved.clone();
            ByteBuffer.wrap(changed).putInt(ITERATIONS_START, count);
            var error = assertThrows(CryptoNotValidException.class, () -> open(wallet, changed));
            assertTrue(error.getMessage().contains("iterations"));
        }
        assertThrows(CryptoNotValidException.class, () -> open(wallet, Arrays.copyOf(saved, saved.length - 1)));
        assertThrows(CryptoNotValidException.class, () -> open(wallet, Arrays.copyOf(saved, saved.length + 1)));
        byte[] oversized = Arrays.copyOf(saved, FRAME_START + 12 + 2 * Integer.BYTES + AEADCiphered.MAX_MSG_SIZE + 1);
        assertThrows(CryptoNotValidException.class, () -> open(wallet, oversized));
    }

    @Test
    void savesFilesAtomicallyAndLegacyFilesStillOpenWithTheirOriginalKey(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("wallet.bin");
        var writer = writer();
        writer.saveFileWithPassphrase(path.toString(), passphrase());
        byte[] original = Files.readAllBytes(path);
        assertThrows(CryptoNotValidException.class, () -> writer.saveFileWithPassphrase(path.toString(), new char[0]));
        assertArrayEquals(original, Files.readAllBytes(path));
        try (var files = Files.list(directory)) {
            assertEquals(1, files.count());
        }
        var reader = reader();
        reader.openFileWithPassphrase(path.toString(), passphrase());
        assertEquals(writer.getWallet(), reader.getWallet());

        Path historic = Path.of("testdata/compat/wallet-legacy.bin");
        assertThrows(CryptoNotValidException.class, () -> reader.openFileWithPassphrase(historic.toString(), passphrase()));
        byte[] legacyKey = reader.keyFromPassPhrase("fixture passphrase", "wallet-test-salt".getBytes(UTF_8));
        reader.openFile(historic.toString(), legacyKey);
        assertEquals(Map.of("record", "legacy"), reader.getWallet());
    }

    private static GenericWallet<LinkedHashMap<String, String>> writer() {
        var wallet = new GenericWallet<>(new LinkedHashMap<>(Map.of("record", "new")));
        wallet.setOpenData(OPEN_DATA);
        return wallet;
    }

    private static GenericWallet<LinkedHashMap<String, String>> reader() {
        return new GenericWallet<>(new LinkedHashMap<>(Map.of("previous", "state")));
    }

    private static char[] passphrase() {
        return "example wallet password \u00e9".toCharArray();
    }

    private static byte[] save(GenericWallet<?> wallet) throws Exception {
        var output = new ByteArrayOutputStream();
        wallet.saveStreamWithPassphrase(output, passphrase(), CUSTOM_ITERATIONS);
        return output.toByteArray();
    }

    private static void open(GenericWallet<?> wallet, byte[] bytes) throws Exception {
        wallet.openStreamWithPassphrase(new ByteArrayInputStream(bytes), passphrase());
    }
}
