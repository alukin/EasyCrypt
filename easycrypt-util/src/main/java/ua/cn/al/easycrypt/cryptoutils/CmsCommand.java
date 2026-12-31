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
package ua.cn.al.easycrypt.cryptoutils;

import java.io.IOException;
import java.net.URI;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import org.bouncycastle.cms.CMSException;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;
import ua.cn.al.easycrypt.impl.cms.PostQuantumCms;

@Command(name = "cms", mixinStandardHelpOptions = true,
        description = "Pilot ML-KEM-768 CMS encryption and decryption.",
        subcommands = {CmsCommand.Encrypt.class, CmsCommand.Decrypt.class})
final class CmsCommand implements Runnable {

    @Spec
    private CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    @Command(name = "encrypt", mixinStandardHelpOptions = true,
            description = "Validate the recipient and encrypt to a new CMS file.")
    static final class Encrypt extends FileCommand {
        @Option(names = "--recipient", required = true, description = "Recipient certificate (PEM or DER).")
        private Path recipient;
        @Option(names = "--recipient-uri", required = true, description = "Expected recipient URI subject alternative name.")
        private URI recipientUri;
        @Option(names = "--trust-anchor", required = true, description = "Trusted CA certificate (PEM or DER).")
        private Path trustAnchor;
        @Option(names = "--trust-anchor-sha256", required = true, description = "Independently verified CA fingerprint.")
        private String fingerprint;
        @Option(names = "--intermediate", description = "Intermediate certificate, repeat from recipient issuer toward root.")
        private List<Path> intermediates = List.of();
        @Option(names = "--crl", required = true, description = "Current complete issuer CRL (PEM or DER), repeat for each CA.")
        private List<Path> crlFiles;

        @Override
        void transfer() throws IOException, GeneralSecurityException, CMSException {
            var chain = new ArrayList<X509Certificate>();
            chain.add(readCertificate(recipient));
            for (Path intermediate : intermediates) {
                chain.add(readCertificate(intermediate));
            }
            var crls = new ArrayList<X509CRL>();
            for (Path file : crlFiles) {
                crls.add(CmsRecipientTrust.crl(readLimited(file, PostQuantumCms.MAX_PLAINTEXT_BYTES)));
            }
            CmsRecipientTrust.validate(chain, recipientUri, readCertificate(trustAnchor), fingerprint, crls);
            byte[] plaintext = readLimited(input, PostQuantumCms.MAX_PLAINTEXT_BYTES);
            try {
                writeNewFile(output, PostQuantumCms.encrypt(plaintext, chain.getFirst()));
            } finally {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    @Command(name = "decrypt", mixinStandardHelpOptions = true,
            description = "Authenticate and decrypt a CMS file using a local PKCS#12 key.")
    static final class Decrypt extends FileCommand {
        @Option(names = "--keystore", required = true, description = "Local PKCS#12 file containing recipient keys.")
        private Path keystore;
        @Option(names = "--alias", description = "Select a key alias when several entries match the envelope.")
        private String alias;
        @Option(names = "--password-file", description = "Local UTF-8 file containing one password line. Otherwise prompt.")
        private Path passwordFile;

        @Override
        void transfer() throws IOException, GeneralSecurityException, CMSException {
            var envelope = PostQuantumCms.read(readLimited(input, PostQuantumCms.MAX_ENVELOPE_BYTES));
            char[] password = readPassword(passwordFile);
            try {
                var store = KeyStore.getInstance("PKCS12");
                try (var source = Files.newInputStream(keystore)) {
                    store.load(source, password);
                }
                String match = alias == null ? findAlias(store, envelope) : alias;
                if (!matches(store, match, envelope) || !(store.getKey(match, password) instanceof PrivateKey key)) {
                    throw new CMSException("The selected PKCS#12 entry does not hold this recipient's private key");
                }
                byte[] plaintext = envelope.decrypt(key);
                try {
                    writeNewFile(output, plaintext);
                } finally {
                    Arrays.fill(plaintext, (byte) 0);
                }
            } finally {
                Arrays.fill(password, '\0');
            }
        }
    }

    abstract static class FileCommand implements Callable<Integer> {
        @Spec
        private CommandSpec spec;
        @Option(names = {"--in", "-i"}, required = true, description = "Input file.")
        Path input;
        @Option(names = {"--out", "-o"}, required = true, description = "New output file.")
        Path output;

        @Override
        public final Integer call() {
            try {
                transfer();
                return PosixExitCodes.OK.exitCode();
            } catch (FileAlreadyExistsException ex) {
                return failure(PosixExitCodes.EX_CANTCREAT, "Output already exists");
            } catch (CMSException | GeneralSecurityException | IllegalArgumentException ex) {
                return failure(PosixExitCodes.EX_DATAERR, ex.getMessage());
            } catch (IOException ex) {
                return failure(PosixExitCodes.EX_IOERR, ex.getMessage());
            }
        }

        abstract void transfer() throws IOException, GeneralSecurityException, CMSException;

        private int failure(PosixExitCodes code, String message) {
            spec.commandLine().getErr().println("CMS " + spec.name() + " failed: " + message);
            return code.exitCode();
        }
    }

    private static X509Certificate readCertificate(Path path) throws IOException, GeneralSecurityException {
        return CmsRecipientTrust.certificate(readLimited(path, 64 * 1024));
    }

    private static byte[] readLimited(Path path, int limit) throws IOException {
        try (var input = Files.newInputStream(path)) {
            byte[] bytes = input.readNBytes(limit + 1);
            if (bytes.length > limit) {
                throw new IOException("Input exceeds " + limit + " bytes: " + path);
            }
            return bytes;
        }
    }

    private static String findAlias(KeyStore store, PostQuantumCms.Envelope envelope)
            throws GeneralSecurityException, CMSException {
        String match = null;
        var aliases = store.aliases();
        while (aliases.hasMoreElements()) {
            String candidate = aliases.nextElement();
            if (matches(store, candidate, envelope)) {
                if (match != null) {
                    throw new CMSException("Multiple PKCS#12 aliases match the recipient; select one with --alias");
                }
                match = candidate;
            }
        }
        if (match == null) {
            throw new CMSException("No PKCS#12 private key entry matches the CMS recipient");
        }
        return match;
    }

    private static boolean matches(KeyStore store, String alias, PostQuantumCms.Envelope envelope)
            throws GeneralSecurityException {
        return store.isKeyEntry(alias) && store.getCertificate(alias) instanceof X509Certificate certificate
                && envelope.matches(certificate);
    }

    private static char[] readPassword(Path file) throws IOException {
        if (file == null) {
            var console = System.console();
            if (console == null) {
                throw new IOException("Use --password-file when no interactive console is available");
            }
            char[] password = console.readPassword("PKCS#12 password: ");
            if (password == null || password.length == 0) {
                throw new IOException("A PKCS#12 password is required");
            }
            return password;
        }

        char[] buffer = new char[4097];
        try (var reader = Files.newBufferedReader(file)) {
            int length = 0;
            int count;
            while (length < buffer.length && (count = reader.read(buffer, length, buffer.length - length)) != -1) {
                length += count;
            }
            if (length == buffer.length) {
                throw new IOException("PKCS#12 password file exceeds 4096 characters");
            }
            if (length > 0 && buffer[length - 1] == '\n') {
                length--;
                if (length > 0 && buffer[length - 1] == '\r') {
                    length--;
                }
            }
            for (int i = 0; i < length; i++) {
                if (buffer[i] == '\r' || buffer[i] == '\n') {
                    throw new IOException("PKCS#12 password file must contain one password line");
                }
            }
            if (length == 0) {
                throw new IOException("A PKCS#12 password is required");
            }
            return Arrays.copyOf(buffer, length);
        } finally {
            Arrays.fill(buffer, '\0');
        }
    }

    private static void writeNewFile(Path output, byte[] content) throws IOException {
        Path target = output.toAbsolutePath();
        Path staged = Files.createTempFile(target.getParent(), ".easycrypt-cms-", ".tmp");
        try {
            Files.write(staged, content);
            // Creating a hard link publishes the complete file without replacing an existing name.
            Files.createLink(target, staged);
        } catch (UnsupportedOperationException ex) {
            throw new IOException("The output directory must support hard links", ex);
        } finally {
            Files.deleteIfExists(staged);
        }
    }
}
