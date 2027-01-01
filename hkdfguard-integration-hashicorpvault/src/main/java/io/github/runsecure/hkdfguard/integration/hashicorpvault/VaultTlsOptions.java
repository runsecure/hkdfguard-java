package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Which certificates a {@link VaultClient} - or the HashiCorp Vault transit key wrapper or secret
 * cache - trusts Vault's to be signed by, and which it presents for the cert auth method
 * (https://developer.hashicorp.com/vault/docs/auth/cert) or a Vault requiring mutual TLS. All unset,
 * the JDK's default trust store decides. Immutable: build one with {@link #builder()}. Files are read
 * when the client is created, through {@link #fileReader()}, which must be set for any of them to be.
 * <p>
 * Certificates are PEM ("CERTIFICATE" blocks). A client key is a PEM "PRIVATE KEY" (PKCS#8),
 * "RSA PRIVATE KEY" (PKCS#1) or "EC PRIVATE KEY" (SEC1, with a named curve) - unencrypted, as
 * vault-client-go reads it.
 * <p>
 * Either can instead come from a password-protected key store, PKCS#12 or JKS: a trust store
 * ({@link #trustStoreFile()}) in place of the PEM CA certificates, a client key store
 * ({@link #clientKeyStoreFile()}) in place of the PEM client certificate and key. A store's
 * password is held only protected, by a protector on the key ring
 * ({@code keyRing.createProtector(PASSWORD_PURPOSE)}, set as {@link #passwordProtector()}): it is
 * decrypted into a char array only while the store is read, and zeroed at once.
 */
public final class VaultTlsOptions {
    private static final Pattern IPV4_LITERAL = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    private static final String CLIENT_ALIAS = "vault-client";

    /** The longest certificate, key or key store file read, in bytes. */
    public static final int MAX_FILE_BYTES = 1024 * 1024;

    /**
     * The purpose to create the key store password protector with -
     * {@code keyRing.createProtector(PASSWORD_PURPOSE)} - so a password protected for TLS can't be
     * decrypted as anything else, nor anything else as it.
     */
    public static final String PASSWORD_PURPOSE = "HkdfGuard.Integration.HashiCorpVault.KeyStorePassword";

    private final Path serverCertificateFile;
    private final byte[] serverCertificatePem;
    private final Path serverCertificateDirectory;
    private final Path clientCertificateFile;
    private final byte[] clientCertificatePem;
    private final Path clientCertificateKeyFile;
    private final byte[] clientCertificateKeyPem;
    private final String serverName;
    private final boolean insecureSkipVerify;
    private final Path trustStoreFile;
    private final String trustStorePassword;
    private final Path clientKeyStoreFile;
    private final String clientKeyStorePassword;
    private final String clientKeyStoreAlias;
    private final DataProtector passwordProtector;
    private final VaultFileReader fileReader;
    // The environment variables VaultClientOptions.fromEnvironment took the CA certificates from.
    private final List<String> caFromEnvironment;

    private VaultTlsOptions(Builder builder) {
        serverCertificateFile = builder.serverCertificateFile;
        serverCertificatePem = builder.serverCertificatePem;
        serverCertificateDirectory = builder.serverCertificateDirectory;
        clientCertificateFile = builder.clientCertificateFile;
        clientCertificatePem = builder.clientCertificatePem;
        clientCertificateKeyFile = builder.clientCertificateKeyFile;
        clientCertificateKeyPem = builder.clientCertificateKeyPem;
        serverName = builder.serverName;
        insecureSkipVerify = builder.insecureSkipVerify;
        trustStoreFile = builder.trustStoreFile;
        trustStorePassword = builder.trustStorePassword;
        clientKeyStoreFile = builder.clientKeyStoreFile;
        clientKeyStorePassword = builder.clientKeyStorePassword;
        clientKeyStoreAlias = builder.clientKeyStoreAlias;
        passwordProtector = builder.passwordProtector;
        fileReader = builder.fileReader;
        caFromEnvironment = builder.caFromEnvironment;
    }

    /** A builder holding the defaults: nothing set. */
    public static Builder builder() {
        return new Builder();
    }

    /** A builder holding these options, to change some of them. */
    public Builder toBuilder() {
        return new Builder()
                .serverCertificateFile(serverCertificateFile)
                .serverCertificatePem(serverCertificatePem)
                .serverCertificateDirectory(serverCertificateDirectory)
                .clientCertificateFile(clientCertificateFile)
                .clientCertificatePem(clientCertificatePem)
                .clientCertificateKeyFile(clientCertificateKeyFile)
                .clientCertificateKeyPem(clientCertificateKeyPem)
                .serverName(serverName)
                .insecureSkipVerify(insecureSkipVerify)
                .trustStoreFile(trustStoreFile)
                .trustStorePassword(trustStorePassword)
                .clientKeyStoreFile(clientKeyStoreFile)
                .clientKeyStorePassword(clientKeyStorePassword)
                .clientKeyStoreAlias(clientKeyStoreAlias)
                .passwordProtector(passwordProtector)
                .fileReader(fileReader)
                .caFromEnvironment(caFromEnvironment);
    }

    /** The environment variables the CA certificates in use came from, to warn of; empty for none. */
    List<String> caFromEnvironment() {
        return serverCertificateFile == null && serverCertificatePem == null && serverCertificateDirectory == null ? List.of() : caFromEnvironment;
    }

    /**
     * Protects password with passwordProtector - a protector on the key ring,
     * {@code keyRing.createProtector(PASSWORD_PURPOSE)} - for {@link Builder#trustStorePassword} or
     * {@link Builder#clientKeyStorePassword}. password is read, never kept or cleared: zero it once
     * this returns.
     *
     * @throws NullPointerException     passwordProtector or password is null
     * @throws IllegalArgumentException password is empty
     */
    public static String protectPassword(DataProtector passwordProtector, char[] password) {
        Objects.requireNonNull(passwordProtector, "passwordProtector");
        Objects.requireNonNull(password, "password");
        if (password.length == 0)
            throw new IllegalArgumentException("A key store password can't be empty.");
        return passwordProtector.encrypt(CharBuffer.wrap(password));
    }

    /** A PEM file of the CA certificate(s) Vault's certificate must chain to - VAULT_CACERT. Takes precedence over the PEM and directory. */
    public Path serverCertificateFile() {
        return serverCertificateFile;
    }

    /** PEM-encoded CA certificate(s) - VAULT_CACERT_BYTES; a copy. Takes precedence over the directory. */
    public byte[] serverCertificatePem() {
        return serverCertificatePem == null ? null : serverCertificatePem.clone();
    }

    /** A directory of PEM-encoded CA certificates - VAULT_CAPATH. Every file in it must hold at least one. */
    public Path serverCertificateDirectory() {
        return serverCertificateDirectory;
    }

    /** A PEM file of the client certificate - VAULT_CLIENT_CERT. Takes precedence over the PEM; needs a key. */
    public Path clientCertificateFile() {
        return clientCertificateFile;
    }

    /** The PEM-encoded client certificate, a copy; needs a key. */
    public byte[] clientCertificatePem() {
        return clientCertificatePem == null ? null : clientCertificatePem.clone();
    }

    /** A PEM file of the client certificate's private key - VAULT_CLIENT_KEY. Takes precedence over the PEM. */
    public Path clientCertificateKeyFile() {
        return clientCertificateKeyFile;
    }

    /**
     * The client certificate's PEM-encoded private key, a copy. These options hold their own copy
     * for as long as they live, since each client built from them reads it again: prefer
     * {@link #clientCertificateKeyFile()}, which is read only while a client is built, and whose
     * bytes are zeroed then.
     */
    public byte[] clientCertificateKeyPem() {
        return clientCertificateKeyPem == null ? null : clientCertificateKeyPem.clone();
    }

    /**
     * The name Vault's certificate must be issued to, when it isn't the address's host (connecting by
     * IP, say) - VAULT_TLS_SERVER_NAME. Only verification uses it: the TLS handshake still names the
     * address's host.
     */
    public String serverName() {
        return serverName;
    }

    /**
     * Accepts any certificate Vault presents - VAULT_SKIP_VERIFY. Anyone between the client and
     * Vault can then read every token and secret: for a throwaway dev server only.
     */
    public boolean insecureSkipVerify() {
        return insecureSkipVerify;
    }

    /**
     * A key store - PKCS#12 or JKS - of the CA certificates Vault's certificate must chain to, its
     * trusted-certificate entries; needs {@link #trustStorePassword()}. Can't be combined with the PEM
     * CA certificates. A PKCS#12 file its password doesn't protect - one with no MAC, or with a
     * private key in the clear - is refused.
     */
    public Path trustStoreFile() {
        return trustStoreFile;
    }

    /** {@link #trustStoreFile()}'s password, protected by {@link #passwordProtector()} ({@link #protectPassword}). */
    public String trustStorePassword() {
        return trustStorePassword;
    }

    /**
     * A key store - PKCS#12 or JKS - holding the client certificate's private key and chain; needs
     * {@link #clientKeyStorePassword()}. Can't be combined with the PEM client certificate and key.
     * A PKCS#12 file its password doesn't protect is refused, as for {@link #trustStoreFile()}.
     */
    public Path clientKeyStoreFile() {
        return clientKeyStoreFile;
    }

    /**
     * {@link #clientKeyStoreFile()}'s password, protected by {@link #passwordProtector()}
     * ({@link #protectPassword}). It unlocks the private key too, as PKCS#12 requires.
     */
    public String clientKeyStorePassword() {
        return clientKeyStorePassword;
    }

    /** The private key entry {@link #clientKeyStoreFile()} presents; null when it holds only one. */
    public String clientKeyStoreAlias() {
        return clientKeyStoreAlias;
    }

    /**
     * Decrypts the key store passwords: a protector on the key ring,
     * {@code keyRing.createProtector(PASSWORD_PURPOSE)}.
     */
    public DataProtector passwordProtector() {
        return passwordProtector;
    }

    /**
     * Reads every file these options name, deciding whether it can be trusted; null, the default, when
     * none is set, and naming a file is then refused as the client is created.
     */
    public VaultFileReader fileReader() {
        return fileReader;
    }

    /** Whether no certificate, key or check is set, so the JDK's defaults decide. */
    public boolean isEmpty() {
        return serverCertificateFile == null && isEmpty(serverCertificatePem) && serverCertificateDirectory == null
                && clientCertificateFile == null && isEmpty(clientCertificatePem)
                && clientCertificateKeyFile == null && isEmpty(clientCertificateKeyPem)
                && serverName == null && !insecureSkipVerify
                && trustStoreFile == null && clientKeyStoreFile == null;
    }

    /**
     * An SSLContext trusting and presenting what these options say.
     *
     * @throws IllegalArgumentException a certificate, key or key store can't be read, or is in a file
     *                                  and no fileReader is set; a client
     *                                  certificate has no key or a key no certificate; a key store has
     *                                  no password, or one passwordProtector didn't protect; or a key
     *                                  store is combined with the PEM it replaces
     */
    SSLContext createSslContext() {
        try {
            var context = SSLContext.getInstance("TLS");
            context.init(clientKeyManager(), trustManagers(), null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Could not set up TLS: " + e.getMessage(), e);
        }
    }

    private TrustManager[] trustManagers() throws GeneralSecurityException {
        if (insecureSkipVerify)
            return new TrustManager[] {new InsecureTrustManager()};

        var roots = serverCertificates();
        if (roots == null && serverName == null)
            return null;

        var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        if (roots == null) {
            factory.init((KeyStore) null);
        } else {
            var store = emptyKeyStore();
            for (var i = 0; i < roots.size(); i++)
                store.setCertificateEntry("ca-" + i, roots.get(i));
            factory.init(store);
        }

        var managers = factory.getTrustManagers();
        if (serverName == null)
            return managers;

        for (var manager : managers) {
            if (manager instanceof X509TrustManager x509)
                return new TrustManager[] {new ServerNameTrustManager(x509, serverName)};
        }
        throw new GeneralSecurityException("The JDK has no X.509 trust manager.");
    }

    private List<X509Certificate> serverCertificates() throws GeneralSecurityException {
        if (trustStoreFile != null) {
            if (serverCertificateFile != null || !isEmpty(serverCertificatePem) || serverCertificateDirectory != null)
                throw new IllegalArgumentException("A trust store and PEM CA certificates can't be given together.");
            return trustStoreCertificates();
        }

        var roots = new ArrayList<X509Certificate>();
        if (serverCertificateFile != null) {
            importCertificates(roots, read(serverCertificateFile), serverCertificateFile.toString());
        } else if (!isEmpty(serverCertificatePem)) {
            importCertificates(roots, serverCertificatePem, "serverCertificatePem");
        } else if (serverCertificateDirectory != null) {
            try (Stream<Path> files = Files.list(serverCertificateDirectory)) {
                for (var file : files.filter(Files::isRegularFile).sorted().toList())
                    importCertificates(roots, read(file), file.toString());
            } catch (IOException e) {
                throw new IllegalArgumentException("Could not list the CA certificates in '" + LogText.quote(String.valueOf(serverCertificateDirectory),
                        LogText.MAX_QUOTED_PATH_LENGTH) + "': " + LogText.quote(String.valueOf(e.getMessage()), LogText.MAX_QUOTED_PATH_LENGTH), e);
            }
        } else {
            return null;
        }
        return roots;
    }

    private static void importCertificates(List<X509Certificate> roots, byte[] pem, String source) {
        var before = roots.size();
        try {
            roots.addAll(certificates(pem));
        } catch (CertificateException e) {
            throw new IllegalArgumentException("Could not read the CA certificate(s) in '" + LogText.quote(source, LogText.MAX_QUOTED_PATH_LENGTH)
                    + "': " + LogText.quote(String.valueOf(e.getMessage()), LogText.MAX_QUOTED_PATH_LENGTH), e);
        }
        if (roots.size() == before)
            throw new IllegalArgumentException("'" + LogText.quote(source, LogText.MAX_QUOTED_PATH_LENGTH) + "' holds no PEM-encoded certificate.");
    }

    // The trusted-certificate entries of the trust store.
    private List<X509Certificate> trustStoreCertificates() throws GeneralSecurityException {
        return withKeyStore(trustStoreFile, trustStorePassword, "trust store", (store, password) -> {
            var roots = new ArrayList<X509Certificate>();
            for (var name : Collections.list(store.aliases())) {
                if (store.isCertificateEntry(name) && store.getCertificate(name) instanceof X509Certificate certificate)
                    roots.add(certificate);
            }
            if (roots.isEmpty())
                throw new IllegalArgumentException("The trust store '" + LogText.quote(String.valueOf(trustStoreFile), LogText.MAX_QUOTED_PATH_LENGTH) + "' holds no trusted certificate.");
            return roots;
        });
    }

    private record ClientKey(List<X509Certificate> chain, PrivateKey key) {
    }

    private X509ExtendedKeyManager[] clientKeyManager() throws GeneralSecurityException {
        var hasCertificate = clientCertificateFile != null || !isEmpty(clientCertificatePem);
        var hasKey = clientCertificateKeyFile != null || !isEmpty(clientCertificateKeyPem);
        if (clientKeyStoreFile != null && (hasCertificate || hasKey))
            throw new IllegalArgumentException("A client key store and a PEM client certificate or key can't be given together.");
        if (hasCertificate != hasKey)
            throw new IllegalArgumentException("A client certificate and its key must be given together.");
        if (!hasCertificate && clientKeyStoreFile == null)
            return null;

        var client = clientKeyStoreFile != null ? clientKeyFromStore() : clientKeyFromPem();
        var store = emptyKeyStore();
        var password = new char[0];
        store.setKeyEntry(CLIENT_ALIAS, client.key(), password, client.chain().toArray(X509Certificate[]::new));
        var factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(store, password);
        for (var manager : factory.getKeyManagers()) {
            if (manager instanceof X509ExtendedKeyManager x509)
                return new X509ExtendedKeyManager[] {new ClientKeyManager(x509)};
        }
        throw new GeneralSecurityException("The JDK has no X.509 key manager.");
    }

    private ClientKey clientKeyFromPem() {
        // Read from its file, the certificate PEM may hold the key too: zeroed like the key's.
        var certificateFromFile = clientCertificateFile != null;
        var certificatePem = certificateFromFile ? read(clientCertificateFile) : clientCertificatePem;
        // A key read from its file is this call's own, zeroed once the key is made; the options'
        // copy is read again by the next client, so is left as it is.
        var keyFromFile = clientCertificateKeyFile != null;
        byte[] keyPem = null;
        List<X509Certificate> chain;
        PrivateKey key;
        try {
            // Read inside the try, so a key file that can't be read still zeroes the certificate's.
            keyPem = keyFromFile ? read(clientCertificateKeyFile) : clientCertificateKeyPem;
            chain = certificates(certificatePem);
            key = privateKey(keyPem);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Could not read the client certificate and key: " + e.getMessage(), e);
        } finally {
            if (keyFromFile)
                ArrayUtility.zeroMemory(keyPem);
            if (certificateFromFile)
                ArrayUtility.zeroMemory(certificatePem);
        }
        if (chain.isEmpty())
            throw new IllegalArgumentException("Could not read the client certificate and key: the certificate PEM holds no certificate.");
        return new ClientKey(chain, key);
    }

    // The client key store's private key entry: the one named clientKeyStoreAlias, or its only one.
    private ClientKey clientKeyFromStore() throws GeneralSecurityException {
        return withKeyStore(clientKeyStoreFile, clientKeyStorePassword, "client key store", (store, password) -> {
            var alias = clientKeyStoreAlias;
            if (alias == null) {
                for (var name : Collections.list(store.aliases())) {
                    if (!store.entryInstanceOf(name, KeyStore.PrivateKeyEntry.class))
                        continue;
                    if (alias != null)
                        throw new IllegalArgumentException("The client key store '" + LogText.quote(String.valueOf(clientKeyStoreFile), LogText.MAX_QUOTED_PATH_LENGTH)
                                + "' holds more than one private key: name the one to present with clientKeyStoreAlias.");
                    alias = name;
                }
                if (alias == null)
                    throw new IllegalArgumentException("The client key store '" + LogText.quote(String.valueOf(clientKeyStoreFile), LogText.MAX_QUOTED_PATH_LENGTH) + "' holds no private key.");
            } else if (!store.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
                throw new IllegalArgumentException("The client key store '" + LogText.quote(String.valueOf(clientKeyStoreFile), LogText.MAX_QUOTED_PATH_LENGTH) + "' holds no private key named '" + LogText.quote(alias) + "'.");
            }

            // The store's password unlocks the key too, as PKCS#12 requires.
            var key = (PrivateKey) store.getKey(alias, password);
            var chain = new ArrayList<X509Certificate>();
            for (var certificate : store.getCertificateChain(alias)) {
                if (!(certificate instanceof X509Certificate x509))
                    throw new IllegalArgumentException("The client key store '" + LogText.quote(String.valueOf(clientKeyStoreFile), LogText.MAX_QUOTED_PATH_LENGTH) + "' holds a certificate that isn't X.509.");
                chain.add(x509);
            }
            return new ClientKey(chain, key);
        });
    }

    private interface KeyStoreUse<T> {
        T apply(KeyStore store, char[] password) throws GeneralSecurityException;
    }

    // Reads file - PKCS#12 or JKS, whichever it is - unlocked with the password protectedPassword
    // holds, and hands it and the password to use. The password is decrypted only for that, and
    // zeroed once it returns.
    private <T> T withKeyStore(Path file, String protectedPassword, String what, KeyStoreUse<T> use) throws GeneralSecurityException {
        if (protectedPassword == null || protectedPassword.isEmpty())
            throw new IllegalArgumentException("The " + what + " '" + LogText.quote(String.valueOf(file), LogText.MAX_QUOTED_PATH_LENGTH) + "' needs its password, protected: VaultTlsOptions.protectPassword.");
        if (passwordProtector == null)
            throw new IllegalArgumentException("The " + what + "'s password needs the protector that protected it: set passwordProtector.");

        var password = decryptPassword(protectedPassword, what);
        try {
            KeyStore store;
            try {
                store = loadKeyStore(file, password, what);
            } catch (IOException e) {
                // A wrong password is reported as an IOException too.
                throw new IllegalArgumentException("Could not read the " + what + " '" + LogText.quote(String.valueOf(file), LogText.MAX_QUOTED_PATH_LENGTH) + "': "
                        + LogText.quote(String.valueOf(e.getMessage()), LogText.MAX_QUOTED_PATH_LENGTH), e);
            }
            return use.apply(store, password);
        } finally {
            ArrayUtility.zeroMemory(password);
        }
    }

    private static final int JKS_MAGIC = 0xFEEDFEED;
    private static final int JCEKS_MAGIC = 0xCECECECE;

    // The store in file. KeyStore loads a PKCS#12 file with no MAC whatever the password, so what it
    // holds is checked first (Pkcs12Protection), in the very bytes then loaded; they may hold a key
    // in the clear, so are zeroed. A Java key store, known by its first four bytes, always carries a
    // digest keyed by its password, which KeyStore checks.
    private KeyStore loadKeyStore(Path file, char[] password, String what) throws GeneralSecurityException, IOException {
        var contents = readFile(file);
        try {
            var type = switch (contents.length < 4 ? 0 : ByteBuffer.wrap(contents).getInt()) {
                case JKS_MAGIC -> "JKS";
                case JCEKS_MAGIC -> "JCEKS";
                default -> "PKCS12";
            };
            if (type.equals("PKCS12")) {
                var reason = Pkcs12Protection.unprotected(contents);
                if (reason != null)
                    throw new IllegalArgumentException("Could not read the " + what + " '" + LogText.quote(String.valueOf(file), LogText.MAX_QUOTED_PATH_LENGTH)
                            + "': it isn't protected by its password: " + reason);
            }
            var store = KeyStore.getInstance(type);
            store.load(new ByteArrayInputStream(contents), password);
            return store;
        } finally {
            ArrayUtility.zeroMemory(contents);
        }
    }

    // The password protectedPassword holds, in an array exactly its length that the caller zeroes.
    // The protector's exceptions aren't chained: a parser handed an unprotected password could
    // quote it.
    private char[] decryptPassword(String protectedPassword, String what) {
        int maxLength;
        try {
            maxLength = passwordProtector.getMaxDecryptedLength(protectedPassword);
        } catch (IllegalArgumentException | CryptographicException | NoSuchElementException e) {
            throw notProtected(what);
        }
        if (maxLength < 0)
            throw notProtected(what);

        var chars = new char[maxLength];
        try {
            int length;
            try {
                length = passwordProtector.decrypt(protectedPassword, chars);
            } catch (IllegalArgumentException | CryptographicException | NoSuchElementException e) {
                throw notProtected(what);
            }
            return Arrays.copyOf(chars, length);
        } finally {
            ArrayUtility.zeroMemory(chars);
        }
    }

    private static IllegalArgumentException notProtected(String what) {
        return new IllegalArgumentException("The " + what + "'s password isn't protected by passwordProtector: "
                + "give VaultTlsOptions.protectPassword(passwordProtector, password), never the password itself.");
    }

    // An in-memory key store, empty.
    private static KeyStore emptyKeyStore() throws GeneralSecurityException {
        var store = KeyStore.getInstance("PKCS12");
        try {
            store.load(null, null);
        } catch (IOException e) {
            // Nothing is read: an empty store has no input to fail on.
            throw new UncheckedIOException(e);
        }
        return store;
    }

    private static final byte[] BEGIN_CERTIFICATE = "-----BEGIN CERTIFICATE-----".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] END_CERTIFICATE = "-----END CERTIFICATE-----".getBytes(StandardCharsets.US_ASCII);

    // The certificates in pem, found as bytes: pem may be a combined certificate-and-key file, and
    // nothing but the CERTIFICATE blocks - public - is copied or decoded, so its key never becomes a
    // String or an unzeroed array here.
    private static List<X509Certificate> certificates(byte[] pem) throws CertificateException {
        var factory = CertificateFactory.getInstance("X.509");
        var certificates = new ArrayList<X509Certificate>();
        var from = 0;
        while (true) {
            var begin = indexOf(pem, BEGIN_CERTIFICATE, from);
            if (begin < 0)
                break;
            var bodyStart = begin + BEGIN_CERTIFICATE.length;
            var end = indexOf(pem, END_CERTIFICATE, bodyStart);
            if (end < 0)
                throw new CertificateException("A CERTIFICATE block has no END line.");
            // Checked in place, before anything is copied: a block missing its END line could
            // run on into the key that follows it.
            for (var i = bodyStart; i < end; i++) {
                if (!isBase64OrSpace(pem[i]))
                    throw new CertificateException("A CERTIFICATE block holds something other than base64.");
            }
            var body = Arrays.copyOfRange(pem, bodyStart, end);
            certificates.add((X509Certificate) factory.generateCertificate(new ByteArrayInputStream(Base64.getMimeDecoder().decode(body))));
            from = end + END_CERTIFICATE.length;
        }
        return certificates;
    }

    private static boolean isBase64OrSpace(byte b) {
        return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '='
                || b == ' ' || b == '\t' || b == '\r' || b == '\n';
    }

    // The PEM labels a private key may have.
    private static final List<String> KEY_LABELS = List.of("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY");

    // The first private key in pem. Found and decoded as bytes - never a String, which can't be
    // zeroed - and every array that held the key (the DER, and the PKCS#8 it is wrapped in) is
    // zeroed once the key is made. The JDK's own copies, in the spec and the key, can't be.
    private static PrivateKey privateKey(byte[] pem) throws GeneralSecurityException {
        String label = null;
        var bodyStart = -1;
        var bodyEnd = -1;
        for (var candidate : KEY_LABELS) {
            var begin = ("-----BEGIN " + candidate + "-----").getBytes(StandardCharsets.US_ASCII);
            var at = indexOf(pem, begin, 0);
            if (at < 0 || (bodyStart >= 0 && at >= bodyStart))
                continue;
            var end = indexOf(pem, ("-----END " + candidate + "-----").getBytes(StandardCharsets.US_ASCII), at + begin.length);
            if (end < 0)
                continue;
            label = candidate;
            bodyStart = at + begin.length;
            bodyEnd = end;
        }
        if (label == null)
            throw new IllegalArgumentException("the key PEM holds no private key");
        if (label.equals("ENCRYPTED PRIVATE KEY"))
            throw new IllegalArgumentException("the key is encrypted; give it unencrypted, as vault-client-go reads it");

        byte[] der = null;
        byte[] pkcs8 = null;
        try {
            der = decodeBase64(pem, bodyStart, bodyEnd);
            pkcs8 = switch (label) {
                case "RSA PRIVATE KEY" -> Der.rsaToPkcs8(der);
                case "EC PRIVATE KEY" -> Der.ecToPkcs8(der);
                default -> der;
            };
            for (var algorithm : List.of("RSA", "EC", "Ed25519", "Ed448", "RSASSA-PSS")) {
                try {
                    return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
                } catch (GeneralSecurityException ignored) {
                    // Another algorithm's key.
                }
            }
            throw new IllegalArgumentException("the private key's algorithm isn't RSA, EC or EdDSA");
        } finally {
            ArrayUtility.zeroMemory(der);
            if (pkcs8 != der)
                ArrayUtility.zeroMemory(pkcs8);
        }
    }

    // pem[start, end) decoded from MIME base64 into an exact array; the decoder's own is zeroed.
    private static byte[] decodeBase64(byte[] pem, int start, int end) {
        ByteBuffer decoded;
        try {
            decoded = Base64.getMimeDecoder().decode(ByteBuffer.wrap(pem, start, end - start));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the private key PEM isn't valid base64");
        }
        var bytes = new byte[decoded.remaining()];
        decoded.get(bytes);
        if (decoded.hasArray())
            ArrayUtility.zeroMemory(decoded.array());
        return bytes;
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (var i = from; i <= haystack.length - needle.length; i++) {
            for (var j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j])
                    continue outer;
            }
            return i;
        }
        return -1;
    }

    private byte[] read(Path file) {
        try {
            return readFile(file);
        } catch (IOException e) {
            throw new IllegalArgumentException("Could not read '" + LogText.quote(String.valueOf(file), LogText.MAX_QUOTED_PATH_LENGTH) + "': "
                    + LogText.quote(String.valueOf(e.getMessage()), LogText.MAX_QUOTED_PATH_LENGTH), e);
        }
    }

    // file's content through fileReader, whatever it fails with reported as an IOException.
    private byte[] readFile(Path file) throws IOException {
        if (fileReader == null)
            throw new IllegalArgumentException("'" + LogText.quote(String.valueOf(file), LogText.MAX_QUOTED_PATH_LENGTH) + "' isn't read: whoever can"
                    + " change it decides which server gets every token, or who the client is, so set VaultTlsOptions' fileReader to one that"
                    + " checks who can - TrustedFile in hkdfguard-securefile - or, for a file already protected, VaultFileReader.unchecked().");
        byte[] content;
        try {
            content = fileReader.read(file, MAX_FILE_BYTES);
        } catch (RuntimeException e) {
            // TrustedFile.readAsync(...).join() wraps its IOException.
            var cause = FutureUtility.unwrap(e);
            throw cause instanceof IOException io ? io : new IOException(cause.getMessage(), cause);
        }
        if (content == null)
            throw new IOException("the file reader returned nothing");
        if (content.length > MAX_FILE_BYTES) {
            ArrayUtility.zeroMemory(content);
            throw new IOException("the file is longer than " + MAX_FILE_BYTES + " bytes");
        }
        return content;
    }

    private static boolean isEmpty(byte[] bytes) {
        return bytes == null || bytes.length == 0;
    }

    /**
     * Whether certificate is issued to name, as Go's VerifyHostname decides: an IP literal against
     * the certificate's IP addresses, any other name against its DNS names (a "*." wildcard matching
     * one leftmost label), case-insensitively. Its subject's common name doesn't count.
     */
    static boolean matchesHostname(X509Certificate certificate, String name) {
        java.util.Collection<List<?>> alternatives;
        try {
            alternatives = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            return false;
        }
        if (alternatives == null)
            return false;

        var host = name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
        if (host.startsWith("[") && host.endsWith("]"))
            host = host.substring(1, host.length() - 1);
        var ip = IPV4_LITERAL.matcher(host).matches() || host.contains(":") ? literal(host) : null;

        for (var alternative : alternatives) {
            var type = (Integer) alternative.get(0);
            var value = String.valueOf(alternative.get(1));
            if (ip != null) {
                if (type == 7 && ip.equals(literal(value)))
                    return true;
            } else if (type == 2 && matchesDnsName(value, host)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesDnsName(String pattern, String host) {
        pattern = pattern.toLowerCase(Locale.ROOT);
        host = host.toLowerCase(Locale.ROOT);
        if (pattern.endsWith("."))
            pattern = pattern.substring(0, pattern.length() - 1);
        if (!pattern.startsWith("*."))
            return pattern.equals(host);

        var dot = host.indexOf('.');
        return dot > 0 && host.substring(dot).equals(pattern.substring(1));
    }

    // An IP literal's address, never resolving a name: callers pass only literals.
    private static InetAddress literal(String ip) {
        try {
            return InetAddress.getByName(ip);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /**
     * Trusts what the JDK's trust manager trusts, but checks the name against serverName rather than
     * the address's host. The JDK's manager is still given the connection, with only its own name
     * check turned off, so it applies what it takes from one: the TLS algorithm constraints
     * (jdk.tls.disabledAlgorithms, and the signature algorithms the handshake agreed) and any OCSP
     * response the server stapled.
     */
    private static final class ServerNameTrustManager extends X509ExtendedTrustManager {
        private final X509TrustManager trust;
        private final String serverName;

        ServerNameTrustManager(X509TrustManager trust, String serverName) {
            this.trust = trust;
            this.serverName = serverName;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            // The two-argument check verifies the chain, never a host name.
            trust.checkServerTrusted(chain, authType);
            checkName(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            // java.net.http connects through an SSLEngine, never an SSLSocket, so this isn't reached
            // by the client these options configure: the chain is verified without the connection.
            checkServerTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            if (engine != null && trust instanceof X509ExtendedTrustManager extended) {
                extended.checkServerTrusted(chain, authType, new UnnamedEngine(engine));
                checkName(chain);
            } else {
                checkServerTrusted(chain, authType);
            }
        }

        private void checkName(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0 || !matchesHostname(chain[0], serverName))
                throw new CertificateException("Vault's certificate isn't issued to '" + LogText.quote(serverName) + "' (VAULT_TLS_SERVER_NAME).");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("A Vault client authenticates no clients.");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return trust.getAcceptedIssuers();
        }
    }

    /**
     * A connection's SSLEngine as a trust manager reads it, but asking for no endpoint identification:
     * what lets the JDK's trust manager check a chain against the connection without checking the
     * name, which {@link ServerNameTrustManager} does itself. Read-only: nothing that would change or
     * drive the connection is passed on.
     */
    private static final class UnnamedEngine extends SSLEngine {
        private final SSLEngine engine;

        UnnamedEngine(SSLEngine engine) {
            super(engine.getPeerHost(), engine.getPeerPort());
            this.engine = engine;
        }

        @Override
        public SSLParameters getSSLParameters() {
            // A copy, as SSLEngine documents: changing it leaves the connection's own as they are.
            var parameters = engine.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm(null);
            return parameters;
        }

        @Override
        public SSLSession getHandshakeSession() {
            return engine.getHandshakeSession();
        }

        @Override
        public SSLSession getSession() {
            return engine.getSession();
        }

        @Override
        public String getApplicationProtocol() {
            return engine.getApplicationProtocol();
        }

        @Override
        public String getHandshakeApplicationProtocol() {
            return engine.getHandshakeApplicationProtocol();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return engine.getSupportedCipherSuites();
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return engine.getEnabledCipherSuites();
        }

        @Override
        public String[] getSupportedProtocols() {
            return engine.getSupportedProtocols();
        }

        @Override
        public String[] getEnabledProtocols() {
            return engine.getEnabledProtocols();
        }

        @Override
        public SSLEngineResult.HandshakeStatus getHandshakeStatus() {
            return engine.getHandshakeStatus();
        }

        @Override
        public boolean getUseClientMode() {
            return engine.getUseClientMode();
        }

        @Override
        public boolean getNeedClientAuth() {
            return engine.getNeedClientAuth();
        }

        @Override
        public boolean getWantClientAuth() {
            return engine.getWantClientAuth();
        }

        @Override
        public boolean getEnableSessionCreation() {
            return engine.getEnableSessionCreation();
        }

        @Override
        public boolean isInboundDone() {
            return engine.isInboundDone();
        }

        @Override
        public boolean isOutboundDone() {
            return engine.isOutboundDone();
        }

        @Override
        public Runnable getDelegatedTask() {
            return null;
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
            throw readOnly();
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
            throw readOnly();
        }

        @Override
        public void closeInbound() {
            throw readOnly();
        }

        @Override
        public void closeOutbound() {
            throw readOnly();
        }

        @Override
        public void beginHandshake() {
            throw readOnly();
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
            throw readOnly();
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
            throw readOnly();
        }

        @Override
        public void setUseClientMode(boolean mode) {
            throw readOnly();
        }

        @Override
        public void setNeedClientAuth(boolean need) {
            throw readOnly();
        }

        @Override
        public void setWantClientAuth(boolean want) {
            throw readOnly();
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
            throw readOnly();
        }

        @Override
        public void setSSLParameters(SSLParameters parameters) {
            throw readOnly();
        }

        private static UnsupportedOperationException readOnly() {
            return new UnsupportedOperationException("This view of the connection is read-only.");
        }
    }

    /** Accepts any certificate: insecureSkipVerify. */
    private static final class InsecureTrustManager extends X509ExtendedTrustManager {
        @Override
        @SuppressWarnings("java:S4830")
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // insecureSkipVerify: accepted unchecked, as the option says.
        }

        @Override
        @SuppressWarnings("java:S4830")
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {
            // insecureSkipVerify.
        }

        @Override
        @SuppressWarnings("java:S4830")
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            // insecureSkipVerify.
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("A Vault client authenticates no clients.");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    /**
     * Presents the client certificate whatever CAs Vault says it accepts, as vault-client-go does:
     * the cert auth method's CAs needn't be in the server's own list.
     */
    private static final class ClientKeyManager extends X509ExtendedKeyManager {
        private final X509ExtendedKeyManager keys;

        ClientKeyManager(X509ExtendedKeyManager keys) {
            this.keys = keys;
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            return CLIENT_ALIAS;
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
            return CLIENT_ALIAS;
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return new String[] {CLIENT_ALIAS};
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return keys.getCertificateChain(alias);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return keys.getPrivateKey(alias);
        }
    }

    /** Just enough DER to wrap a PKCS#1 or SEC1 key in PKCS#8. */
    private static final class Der {
        private static final byte[] RSA_ALGORITHM = {
            0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
        private static final byte[] EC_PUBLIC_KEY_OID = {0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01};
        private static final byte[] VERSION_0 = {0x02, 0x01, 0x00};

        // The result holds the key; every intermediate array that did is zeroed.
        static byte[] rsaToPkcs8(byte[] pkcs1) {
            var octets = tlv(0x04, pkcs1);
            try {
                return sequence(VERSION_0, RSA_ALGORITHM, octets);
            } finally {
                ArrayUtility.zeroMemory(octets);
            }
        }

        // ECPrivateKey ::= SEQUENCE { version, privateKey OCTET STRING, [0] parameters, [1] publicKey }
        static byte[] ecToPkcs8(byte[] sec1) {
            var curve = curveOid(sec1);
            var octets = tlv(0x04, sec1);
            try {
                return sequence(VERSION_0, sequence(EC_PUBLIC_KEY_OID, curve), octets);
            } finally {
                ArrayUtility.zeroMemory(octets);
            }
        }

        private static byte[] curveOid(byte[] sec1) {
            var position = new int[] {0};
            var outer = header(sec1, position, 0x30);
            var end = position[0] + outer;
            while (position[0] < end) {
                var tag = sec1[position[0]] & 0xFF;
                var start = position[0];
                var length = header(sec1, position, tag);
                if (tag == 0xA0) {
                    var oidStart = position[0];
                    var oidLength = header(sec1, position, 0x06);
                    var oid = new byte[position[0] - oidStart + oidLength];
                    System.arraycopy(sec1, oidStart, oid, 0, oid.length);
                    return oid;
                }
                position[0] += length;
                if (position[0] <= start)
                    break;
            }
            throw new IllegalArgumentException("the EC private key names no curve");
        }

        // Reads a tag (which must be expected) and length at position[0], leaving it at the contents.
        private static int header(byte[] der, int[] position, int expected) {
            var p = position[0];
            if (p + 2 > der.length || (der[p] & 0xFF) != expected)
                throw new IllegalArgumentException("the private key isn't DER");
            p++;
            int length = der[p++] & 0xFF;
            if (length > 0x80) {
                var bytes = length - 0x80;
                if (bytes > 3 || p + bytes > der.length)
                    throw new IllegalArgumentException("the private key isn't DER");
                length = 0;
                for (var i = 0; i < bytes; i++)
                    length = length << 8 | (der[p++] & 0xFF);
            } else if (length == 0x80) {
                throw new IllegalArgumentException("the private key isn't DER");
            }
            if (p + length > der.length)
                throw new IllegalArgumentException("the private key isn't DER");
            position[0] = p;
            return length;
        }

        private static byte[] sequence(byte[]... parts) {
            var total = 0;
            for (var part : parts)
                total += part.length;
            var contents = new byte[total];
            var offset = 0;
            for (var part : parts) {
                System.arraycopy(part, 0, contents, offset, part.length);
                offset += part.length;
            }
            try {
                return tlv(0x30, contents);
            } finally {
                ArrayUtility.zeroMemory(contents);
            }
        }

        private static byte[] tlv(int tag, byte[] contents) {
            var length = contents.length;
            byte[] header;
            if (length < 0x80)
                header = new byte[] {(byte) tag, (byte) length};
            else if (length < 0x100)
                header = new byte[] {(byte) tag, (byte) 0x81, (byte) length};
            else if (length < 0x10000)
                header = new byte[] {(byte) tag, (byte) 0x82, (byte) (length >> 8), (byte) length};
            else
                header = new byte[] {(byte) tag, (byte) 0x83, (byte) (length >> 16), (byte) (length >> 8), (byte) length};

            var result = new byte[header.length + length];
            System.arraycopy(header, 0, result, 0, header.length);
            System.arraycopy(contents, 0, result, header.length, length);
            return result;
        }
    }

    /** Builds {@link VaultTlsOptions}; nothing starts set. */
    public static final class Builder {
        private Path serverCertificateFile;
        private byte[] serverCertificatePem;
        private Path serverCertificateDirectory;
        private Path clientCertificateFile;
        private byte[] clientCertificatePem;
        private Path clientCertificateKeyFile;
        private byte[] clientCertificateKeyPem;
        private String serverName;
        private boolean insecureSkipVerify;
        private Path trustStoreFile;
        private String trustStorePassword;
        private Path clientKeyStoreFile;
        private String clientKeyStorePassword;
        private String clientKeyStoreAlias;
        private DataProtector passwordProtector;
        private VaultFileReader fileReader;
        private List<String> caFromEnvironment = List.of();

        private Builder() {
        }

        /** See {@link VaultTlsOptions#serverCertificateFile()}. */
        public Builder serverCertificateFile(Path file) {
            this.serverCertificateFile = file;
            return this;
        }

        /** See {@link VaultTlsOptions#serverCertificatePem()}; copied. */
        public Builder serverCertificatePem(byte[] pem) {
            this.serverCertificatePem = pem == null ? null : pem.clone();
            return this;
        }

        /** See {@link VaultTlsOptions#serverCertificateDirectory()}. */
        public Builder serverCertificateDirectory(Path directory) {
            this.serverCertificateDirectory = directory;
            return this;
        }

        /** See {@link VaultTlsOptions#clientCertificateFile()}. */
        public Builder clientCertificateFile(Path file) {
            this.clientCertificateFile = file;
            return this;
        }

        /** See {@link VaultTlsOptions#clientCertificatePem()}; copied. */
        public Builder clientCertificatePem(byte[] pem) {
            this.clientCertificatePem = pem == null ? null : pem.clone();
            return this;
        }

        /** See {@link VaultTlsOptions#clientCertificateKeyFile()}. */
        public Builder clientCertificateKeyFile(Path file) {
            this.clientCertificateKeyFile = file;
            return this;
        }

        /** See {@link VaultTlsOptions#clientCertificateKeyPem()}; copied. */
        public Builder clientCertificateKeyPem(byte[] pem) {
            this.clientCertificateKeyPem = pem == null ? null : pem.clone();
            return this;
        }

        /** See {@link VaultTlsOptions#serverName()}. */
        public Builder serverName(String serverName) {
            this.serverName = serverName;
            return this;
        }

        /** See {@link VaultTlsOptions#insecureSkipVerify()}. */
        public Builder insecureSkipVerify(boolean insecureSkipVerify) {
            this.insecureSkipVerify = insecureSkipVerify;
            return this;
        }

        /** See {@link VaultTlsOptions#trustStoreFile()}. */
        public Builder trustStoreFile(Path file) {
            this.trustStoreFile = file;
            return this;
        }

        /** See {@link VaultTlsOptions#trustStorePassword()}: the password as {@link #protectPassword} protected it. */
        public Builder trustStorePassword(String protectedPassword) {
            this.trustStorePassword = protectedPassword;
            return this;
        }

        /** See {@link VaultTlsOptions#clientKeyStoreFile()}. */
        public Builder clientKeyStoreFile(Path file) {
            this.clientKeyStoreFile = file;
            return this;
        }

        /** See {@link VaultTlsOptions#clientKeyStorePassword()}: the password as {@link #protectPassword} protected it. */
        public Builder clientKeyStorePassword(String protectedPassword) {
            this.clientKeyStorePassword = protectedPassword;
            return this;
        }

        /** See {@link VaultTlsOptions#clientKeyStoreAlias()}. */
        public Builder clientKeyStoreAlias(String alias) {
            this.clientKeyStoreAlias = alias;
            return this;
        }

        /** See {@link VaultTlsOptions#passwordProtector()}. */
        public Builder passwordProtector(DataProtector passwordProtector) {
            this.passwordProtector = passwordProtector;
            return this;
        }

        /**
         * See {@link VaultTlsOptions#fileReader()}: how to read every file named here, such as
         * {@code (path, maxBytes) -> TrustedFile.readAsync(path, trust, maxBytes).join()}.
         */
        public Builder fileReader(VaultFileReader fileReader) {
            this.fileReader = fileReader;
            return this;
        }

        Builder caFromEnvironment(List<String> variables) {
            this.caFromEnvironment = List.copyOf(variables);
            return this;
        }

        public VaultTlsOptions build() {
            return new VaultTlsOptions(this);
        }
    }
}
