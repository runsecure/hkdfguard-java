package io.github.runsecure.hkdfguard.options.certificate;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.ProtectedReadOnlyCache;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.securefile.KeyFileTrust;
import io.github.runsecure.hkdfguard.securefile.TrustedFile;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicReference;
import javax.security.auth.x500.X500Principal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Opens the certificate a validated {@link CertificateOptions} describes, as a
 * {@link LoadedCertificate} the caller owns and closes.
 * <ul>
 * <li>A store ({@link CertificateOptions#getWindows() windows}, {@link CertificateOptions#getMacOS()
 * macOS}) is opened through the JDK's KeyStore for it, and of the certificates with the subject and
 * thumbprint configured, the one valid now - with its private key, when one is required - that expires last is
 * returned. Only that one's key is asked for, and the store hands over a handle to it (on Windows,
 * SunMSCAPI's CNG or CryptoAPI handle), never the key itself. The loader never writes to the store,
 * though the JDK opens it with whatever access the account has; it has no read-only mode.</li>
 * <li>A Linux OpenSSL provider source ({@link CertificateOptions#getLinux() linux}) gives the PEM
 * certificate alone: the JDK can't open a provider's key, and validation refuses one.</li>
 * <li>A file ({@link CertificateOptions#getFile() file}) is read with its password, which is
 * decrypted from the password source into a {@code char[]} only while the key is read, and zeroed at
 * once; it is never a String. A PKCS#12 file is opened through KeyStore "PKCS12"; a PEM certificate
 * through CertificateFactory, its encrypted PKCS#8 key through EncryptedPrivateKeyInfo and the JDK's
 * PBES2 cipher, and the key checked to be the certificate's. Either format's password encryption
 * must be PBKDF2 with HMAC-SHA2 and AES, with 2,000 to 10,000,000 iterations and a salt of at least
 * 8 bytes; any legacy scheme is refused, and a PKCS#12 file must also carry a SHA-2 MAC (see
 * Pkcs12Policy). That iteration minimum is what OpenSSL writes by default: it refuses a weakened
 * file, and is no substitute for a long, random password.</li>
 * </ul>
 * A PEM certificate file - {@code File.Path} or {@code Linux.CertificateFile} - that also holds a
 * private key is refused: the key belongs in its own file or provider.
 * <p>
 * <b>Where files are read from.</b> Every file - a certificate, a key, a PKCS#12 file, a Linux
 * provider's certificate - is read through {@link TrustedFile}: only from where no one but the
 * operating system's administrators and the loader's {@link KeyFileTrust} could have written or
 * replaced it or any folder above it, never from a network path on Windows, and never more than
 * {@link #MAX_FILE_BYTES} of it. A certificate that is only to be trusted is exactly as trustworthy
 * as whoever can replace its file. The checks concern who can write the file, not who can read it:
 * keeping an unencrypted key ({@code allowUnprotectedPrivateKey}) unreadable to other accounts is
 * the deployment's to do. Grant hkdfguard-securefile and hkdfguard-platform native access.
 *
 * <p>
 * Whatever the source, a certificate that isn't valid now, that has no private key when one is
 * required, or that doesn't have {@link CertificateOptions#getThumbprint()}'s thumbprint when one is
 * set, is refused. The result holds a private key only when one is required.
 *
 * <p>.NET moves a PEM key on Windows out of the ephemeral key it imports as, so SChannel can present
 * it as a TLS server's; JSSE signs with any JDK key, so there is nothing to move and the Java loader
 * doesn't.
 */
public final class CertificateOptionsLoader {
    private static final DateTimeFormatter UNIVERSAL = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    /** Opens a KeyStore by its type, loaded; the tests hand in their own stores. */
    @FunctionalInterface
    interface StoreOpener {
        KeyStore open(String type) throws GeneralSecurityException, IOException;
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(CertificateOptionsLoader.class);

    private final ProtectedReadOnlyCache passwords;
    private final Clock clock;
    private final CertificateOptionsValidator validator;
    private final StoreOpener openStore;
    private final KeyFileTrust trust;

    /** The longest certificate, key or PKCS#12 file read: 1 MiB, far more than a key and its chain take. */
    public static final int MAX_FILE_BYTES = 1024 * 1024;

    /**
     * The longest password read from the password source, in chars. The source says how long its
     * value may be before the buffer for it is made; a longer one is refused, so a source that
     * answers with a huge length can't make the loader allocate it.
     */
    public static final int MAX_PASSWORD_LENGTH = 64 * 1024;

    /** A loader with no password source, judging validity by the system clock: for stores, and files without a password. */
    public CertificateOptionsLoader() {
        this(null, null);
    }

    /**
     * A loader judging validity by the system clock.
     *
     * @param passwords where a file's password is read from, by
     *                  {@link CertificateFileOptions#getPasswordSecretName()} - a FilePerSecretCacheImpl,
     *                  a remote secret cache, or on Linux hkdfguard-native's NativeSecretSource;
     *                  {@code null} when no file has one
     */
    public CertificateOptionsLoader(ProtectedReadOnlyCache passwords) {
        this(passwords, null);
    }

    /**
     * A loader judging validity by the clock given.
     *
     * @param passwords where a file's password is read from; {@code null} when no file has one
     * @param clock     the clock a certificate's validity is judged by; {@code null} for the system's
     */
    public CertificateOptionsLoader(ProtectedReadOnlyCache passwords, Clock clock) {
        this(passwords, clock, KeyFileTrust.ADMINISTRATORS_ONLY);
    }

    /**
     * A loader that also reads files written by the principals {@code trust} names.
     *
     * @param passwords where a file's password is read from; {@code null} when no file has one
     * @param clock     the clock a certificate's validity is judged by; {@code null} for the system's
     * @param trust     who, besides the operating system's administrators, may own and write a
     *                  certificate, key or PKCS#12 file and the folders above it - the account that
     *                  deploys them, say; {@link KeyFileTrust#ADMINISTRATORS_ONLY}, which the other
     *                  constructors use, for no one
     * @throws NullPointerException trust is null
     */
    public CertificateOptionsLoader(ProtectedReadOnlyCache passwords, Clock clock, KeyFileTrust trust) {
        this(passwords, clock, trust, new CertificateOptionsValidator(), CertificateOptionsLoader::readStore);
    }

    /** A loader with its validator and store reader given, for tests. */
    CertificateOptionsLoader(ProtectedReadOnlyCache passwords, Clock clock, KeyFileTrust trust, CertificateOptionsValidator validator,
                             StoreOpener openStore) {
        this.passwords = passwords;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.trust = Objects.requireNonNull(trust, "trust");
        this.validator = validator;
        this.openStore = openStore;
    }

    /**
     * As {@link #load(CertificateOptions, String)}, for unnamed options.
     *
     * @param options what to open
     * @return the certificate; close it once done
     */
    public LoadedCertificate load(CertificateOptions options) {
        return load(options, null);
    }

    /**
     * Opens the certificate options describes, reading a file's password synchronously - blocking,
     * for a remote password source, until it answers.
     *
     * @param options what to open
     * @param name    the options' name, for named options; it is only reported in a validation failure
     * @return the certificate; close it once done
     * @throws NullPointerException                  {@code options} is null
     * @throws CertificateOptionsValidationException the options aren't valid on this operating system
     * @throws IllegalStateException                 no certificate valid now (with its private key, when
     *                                               required) was found, or a password is needed and
     *                                               the loader has no password source
     * @throws NoSuchElementException                the password source holds no secret by the name given
     * @throws CryptographicException                a file isn't a certificate or key, its password
     *                                               encryption isn't one accepted, the password is
     *                                               wrong or longer than {@link #MAX_PASSWORD_LENGTH},
     *                                               a store couldn't be opened, or the certificate
     *                                               doesn't have the thumbprint pinned
     * @throws UncheckedIOException                  a file couldn't be read: it doesn't exist
     *                                               (NoSuchFileException), its location isn't trusted
     *                                               or this account may not read it
     *                                               (AccessDeniedException), or it is longer than
     *                                               {@link #MAX_FILE_BYTES} (FileTooLargeException)
     */
    public LoadedCertificate load(CertificateOptions options, String name) {
        validator.requireValid(name, options);
        var passwordName = passwordName(options);
        if (passwordName == null)
            return open(options, null);

        var source = passwordSource();
        var maxLength = source.findMaxDecryptedLength(passwordName);
        if (maxLength.isEmpty() || maxLength.getAsInt() == 0)
            throw missingPassword(passwordName);

        var password = new char[passwordBufferLength(passwordName, maxLength.getAsInt())];
        try {
            var length = source.decrypt(passwordName, password);
            return openWithPassword(options, passwordName, password, length);
        } finally {
            ArrayUtility.zeroMemory(password);
        }
    }

    /**
     * As {@link #loadAsync(CertificateOptions, String)}, for unnamed options.
     *
     * @param options what to open
     * @return completes with the certificate; close it once done
     */
    public CompletableFuture<LoadedCertificate> loadAsync(CertificateOptions options) {
        return loadAsync(options, null);
    }

    /**
     * As {@link #load(CertificateOptions, String)}, reading a file's password with the password
     * source's asynchronous members, so a remote one blocks no thread. The certificate itself is
     * opened on the thread that completes the password's read, or - with no password to read - on
     * the calling thread, and the future returned already complete.
     *
     * <p>Invalid options throw from the call itself, as argument errors do; every other failure
     * completes the future exceptionally, with the exceptions {@link #load} throws. Cancelling it
     * cancels the password read; the password's buffer is zeroed once that read completes, and a
     * certificate opened after the cancellation is closed.
     *
     * @param options what to open
     * @param name    the options' name, for named options; it is only reported in a validation failure
     * @return completes with the certificate; close it once done
     * @throws NullPointerException                  {@code options} is null
     * @throws CertificateOptionsValidationException the options aren't valid on this operating system
     */
    public CompletableFuture<LoadedCertificate> loadAsync(CertificateOptions options, String name) {
        validator.requireValid(name, options);
        var passwordName = passwordName(options);
        if (passwordName == null) {
            try {
                return CompletableFuture.completedFuture(open(options, null));
            } catch (RuntimeException e) {
                return CompletableFuture.failedFuture(e);
            }
        }

        var result = new CompletableFuture<LoadedCertificate>();
        var pending = new AtomicReference<CompletableFuture<?>>();
        result.whenComplete((loaded, failure) -> {
            var read = pending.get();
            if (result.isCancelled() && read != null)
                read.cancel(false);
        });

        try {
            var source = passwordSource();
            var lengthRead = source.findMaxDecryptedLengthAsync(passwordName);
            pending.set(lengthRead);
            lengthRead.whenComplete((maxLength, lengthFailure) -> {
                if (lengthFailure != null) {
                    result.completeExceptionally(unwrap(lengthFailure));
                    return;
                }
                if (result.isDone())
                    return;
                if (maxLength == null || maxLength.isEmpty() || maxLength.getAsInt() == 0) {
                    result.completeExceptionally(missingPassword(passwordName));
                    return;
                }

                char[] password;
                CompletableFuture<Integer> decrypt;
                try {
                    password = new char[passwordBufferLength(passwordName, maxLength.getAsInt())];
                } catch (RuntimeException e) {
                    result.completeExceptionally(e);
                    return;
                }
                try {
                    decrypt = source.decryptAsync(passwordName, password);
                } catch (RuntimeException e) {
                    ArrayUtility.zeroMemory(password);
                    result.completeExceptionally(e);
                    return;
                }
                pending.set(decrypt);
                if (result.isCancelled())
                    decrypt.cancel(false);
                // A dependent of the read itself, never of result, so it runs - and zeroes - however
                // result completes.
                decrypt.whenComplete((length, decryptFailure) -> {
                    LoadedCertificate loaded = null;
                    Throwable failure = null;
                    try {
                        if (decryptFailure != null)
                            failure = unwrap(decryptFailure);
                        else if (!result.isDone())
                            loaded = openWithPassword(options, passwordName, password, length);
                    } catch (RuntimeException e) {
                        failure = e;
                    } finally {
                        // Before result completes, so a caller that sees it done never sees the password.
                        ArrayUtility.zeroMemory(password);
                    }
                    if (failure != null)
                        result.completeExceptionally(failure);
                    else if (loaded != null && !result.complete(loaded))
                        loaded.close();
                });
            });
        } catch (RuntimeException e) {
            result.completeExceptionally(e);
        }
        return result;
    }

    // The secret a file's password is in; null when it has none to read. A PKCS#12 file needs its
    // password even for the certificate alone; a PEM certificate without its key needs none.
    private static String passwordName(CertificateOptions options) {
        var file = options.getFile();
        if (file == null)
            return null;
        return file.getFormat() == CertificateFileFormat.PKCS12 || options.isRequirePrivateKey() ? file.getPasswordSecretName() : null;
    }

    private ProtectedReadOnlyCache passwordSource() {
        if (passwords == null)
            throw new IllegalStateException("The certificate's key file has a password, but the loader was given no password source to read it from.");
        return passwords;
    }

    // The buffer the password is read into: as long as the source says the value may be, which is
    // refused, before anything is allocated, when no password is that long.
    private static int passwordBufferLength(String passwordName, int maxLength) {
        if (maxLength < 0 || maxLength > MAX_PASSWORD_LENGTH)
            throw new CryptographicException("The password source says the secret '" + quoted(passwordName) + "' may be " + maxLength
                    + " chars long; a password of at most " + MAX_PASSWORD_LENGTH + " is accepted.");
        return maxLength;
    }

    private static NoSuchElementException missingPassword(String passwordName) {
        return new NoSuchElementException("The password source holds no secret named '" + quoted(passwordName) + "'.");
    }

    private static Throwable unwrap(Throwable failure) {
        return failure instanceof CompletionException && failure.getCause() != null ? failure.getCause() : failure;
    }

    // Opens with the first length chars of password, copied into an exactly sized array zeroed
    // afterwards. None at all - the secret was removed between its length being read and its value -
    // is a missing password, never an empty one to open the file with (security review I-4).
    private LoadedCertificate openWithPassword(CertificateOptions options, String passwordName, char[] password, int length) {
        if (length < 0 || length > password.length)
            throw new IllegalStateException("The password source wrote " + length + " chars into a " + password.length + "-char buffer.");
        if (length == 0)
            throw missingPassword(passwordName);
        var exact = Arrays.copyOf(password, length);
        try {
            return open(options, exact);
        } finally {
            ArrayUtility.zeroMemory(exact);
        }
    }

    // Opens the one source options sets, which validation has made sure of, and checks the result.
    private LoadedCertificate open(CertificateOptions options, char[] password) {
        var require = options.isRequirePrivateKey();
        var thumbprint = Thumbprints.normalize(options.getThumbprint());
        LoadedCertificate certificate;
        if (options.getWindows() != null)
            certificate = fromStore(StoreTypes.windows(options.getWindows().getStoreLocation(), options.getWindows().getStoreName()), options.getWindows(), require, thumbprint);
        else if (options.getMacOS() != null)
            certificate = fromStore(StoreTypes.macOS(options.getMacOS().getStoreLocation(), options.getMacOS().getStoreName()), options.getMacOS(), require, thumbprint);
        else if (options.getLinux() != null)
            certificate = fromProvider(options.getLinux(), require);
        else
            certificate = fromFile(options.getFile(), require, password);

        try {
            var leaf = certificate.getCertificate();
            if (thumbprint != null && !Thumbprints.matches(leaf, thumbprint))
                throw new CryptographicException("The certificate '" + quoted(leaf.getSubjectX500Principal()) + "' (thumbprint " + Thumbprints.of(leaf)
                        + ") isn't the one Thumbprint pins (" + quoted(options.getThumbprint()) + ").");
            if (require && !certificate.hasPrivateKey())
                throw new IllegalStateException("The certificate '" + quoted(leaf.getSubjectX500Principal()) + "' has no private key.");
            if (!isValidNow(leaf))
                throw new IllegalStateException("The certificate '" + quoted(leaf.getSubjectX500Principal()) + "' is valid from "
                        + UNIVERSAL.format(leaf.getNotBefore().toInstant()) + " to " + UNIVERSAL.format(leaf.getNotAfter().toInstant()) + ", not now.");
            return certificate;
        } catch (RuntimeException e) {
            certificate.close();
            throw e;
        }
    }

    private record Candidate(String alias, X509Certificate certificate, boolean hasKey) {
    }

    private LoadedCertificate fromStore(String type, CertificateStoreOptions store, boolean requirePrivateKey, String thumbprint) {
        if (type == null)
            throw new IllegalStateException("The JDK has no KeyStore for the " + StoreTypes.display(store.getStoreLocation()) + " "
                    + StoreTypes.display(store.getStoreName()) + " store.");
        var subject = store.getSubject() == null ? null : new X500Principal(store.getSubject());
        var where = "The " + StoreTypes.display(store.getStoreLocation()) + " " + StoreTypes.display(store.getStoreName()) + " store";
        try {
            var keyStore = openStore.open(type);

            // Compared decoded, as each certificate states its subject, so how either side encodes its
            // strings doesn't matter; ignoring case, as distinguished names compare. A thumbprint, when
            // pinned, narrows that to the one certificate no other can stand in for.
            var named = new ArrayList<Candidate>();
            for (var alias : Collections.list(keyStore.aliases())) {
                if (keyStore.getCertificate(alias) instanceof X509Certificate certificate
                        && (subject == null || DistinguishedNames.sameName(certificate.getSubjectX500Principal(), subject))
                        && (thumbprint == null || Thumbprints.matches(certificate, thumbprint)))
                    named.add(new Candidate(alias, certificate, keyStore.isKeyEntry(alias)));
            }
            var chosen = named.stream()
                    .filter(c -> isValidNow(c.certificate()) && (!requirePrivateKey || c.hasKey()))
                    .max(Comparator.comparing(c -> c.certificate().getNotAfter()))
                    .orElse(null);
            if (chosen == null) {
                var wanted = subject == null ? "whose thumbprint is " + thumbprint
                        : "whose subject is '" + quoted(store.getSubject()) + "'" + (thumbprint == null ? "" : " and thumbprint " + thumbprint);
                throw new IllegalStateException(named.isEmpty()
                        ? where + " holds no certificate " + wanted + "."
                        : where + "'s " + named.size() + " certificate(s) " + wanted + " are all "
                                + (requirePrivateKey ? "expired, not yet valid, or without a private key." : "expired or not yet valid."));
            }

            // Only the chosen one's key, and only when it is required: on Windows a handle to the key
            // in CNG or CryptoAPI.
            var key = requirePrivateKey && keyStore.getKey(chosen.alias(), null) instanceof PrivateKey privateKey ? privateKey : null;
            return new LoadedCertificate(chosen.certificate(), chain(keyStore.getCertificateChain(chosen.alias())), key);
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptographicException(where + " couldn't be opened: " + quoted(e.getMessage()), e);
        }
    }

    private LoadedCertificate fromProvider(LinuxOpenSslProviderOptions linux, boolean requirePrivateKey) {
        if (requirePrivateKey)
            throw new UnsupportedOperationException("An OpenSSL provider's key can't be opened from Java.");
        var certificates = certificateFile(linux.getCertificateFile(), "Linux.CertificateFile");
        return new LoadedCertificate(certificates.get(0), certificates, null);
    }

    private LoadedCertificate fromFile(CertificateFileOptions file, boolean requirePrivateKey, char[] password) {
        if (file.getFormat() == CertificateFileFormat.PKCS12)
            return fromPkcs12(file.getPath(), requirePrivateKey, password);

        var certificates = certificateFile(file.getPath(), "File.Path");
        if (!requirePrivateKey)
            return new LoadedCertificate(certificates.get(0), certificates, null);

        var pem = readFile(file.getKeyPath());
        try {
            var key = PemKeys.read(pem, file.getPasswordSecretName() == null ? null : password, file.getKeyPath());
            if (!PemKeys.matches(key, certificates.get(0).getPublicKey()))
                throw new CryptographicException("The private key in '" + quoted(file.getKeyPath()) + "' isn't the key of the certificate in '" + quoted(file.getPath()) + "'.");
            if (file.getPasswordSecretName() == null)
                HkdfGuardLog.unprotectedPrivateKeyLoaded(LOGGER, file.getKeyPath());
            return new LoadedCertificate(certificates.get(0), certificates, key);
        } finally {
            ArrayUtility.zeroMemory(pem);
        }
    }

    // A PKCS#12 file's one key entry, else (it has none) its first certificate. A file with more than
    // one key entry is refused - which is meant isn't said, and KeyStore lists them in no set order -
    // and the key must be its certificate's. With no password it is opened with an empty one, as
    // .NET opens one. How the file is protected is checked before the JDK, which accepts anything,
    // opens it.
    private LoadedCertificate fromPkcs12(String path, boolean requirePrivateKey, char[] password) {
        var contents = readFile(path);
        var pfxPassword = password == null ? new char[0] : password;
        try {
            Pkcs12Policy.requireProtected(contents, path);
            var keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(new ByteArrayInputStream(contents), pfxPassword);

            var keyEntries = new ArrayList<String>();
            String firstCertificate = null;
            for (var alias : Collections.list(keyStore.aliases())) {
                if (!(keyStore.getCertificate(alias) instanceof X509Certificate))
                    continue;
                if (keyStore.isKeyEntry(alias))
                    keyEntries.add(alias);
                else if (firstCertificate == null)
                    firstCertificate = alias;
            }
            if (keyEntries.size() > 1)
                throw new CryptographicException("The PKCS#12 file '" + quoted(path) + "' holds " + keyEntries.size()
                        + " private keys, so which certificate is meant isn't clear: export the one certificate, with its key and chain, on its own.");
            var chosen = keyEntries.isEmpty() ? firstCertificate : keyEntries.get(0);
            if (chosen == null)
                throw new CryptographicException("The PKCS#12 file '" + quoted(path) + "' holds no certificate.");

            var key = requirePrivateKey && keyStore.isKeyEntry(chosen) && keyStore.getKey(chosen, pfxPassword) instanceof PrivateKey privateKey
                    ? privateKey
                    : null;
            var leaf = (X509Certificate) keyStore.getCertificate(chosen);
            if (key != null && !PemKeys.matches(key, leaf.getPublicKey()))
                throw new CryptographicException("The private key in the PKCS#12 file '" + quoted(path) + "' isn't the key of the certificate stored with it.");
            // An empty password - none configured (File.AllowUnprotectedPrivateKey), or an empty
            // secret - protects the key no better than a plaintext PEM key, so it is warned of alike.
            if (key != null && pfxPassword.length == 0)
                HkdfGuardLog.unprotectedPrivateKeyLoaded(LOGGER, path);
            return new LoadedCertificate(leaf, chain(keyStore.getCertificateChain(chosen)), key);
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptographicException("The PKCS#12 file '" + quoted(path) + "' couldn't be opened: its password is wrong, or it isn't PKCS#12.", e);
        } finally {
            ArrayUtility.zeroMemory(contents);
        }
    }

    private static List<X509Certificate> chain(java.security.cert.Certificate[] chain) {
        var certificates = new ArrayList<X509Certificate>();
        if (chain != null) {
            for (var certificate : chain) {
                if (certificate instanceof X509Certificate x509)
                    certificates.add(x509);
            }
        }
        return certificates;
    }

    // Every certificate of the PEM (or DER) file setting names, in order. A file that also holds a
    // private key - a combined certificate-and-key PEM - is refused: that key would sit, unnoticed,
    // where only a certificate is expected and readable. The bytes read are zeroed either way.
    private List<X509Certificate> certificateFile(String path, String setting) {
        var contents = readFile(path);
        try {
            if (PemKeys.holdsPrivateKey(contents))
                throw new CryptographicException(setting + " holds a private key. Give the certificate alone there, and the key in its own file or provider.");
            return certificates(contents, path);
        } finally {
            ArrayUtility.zeroMemory(contents);
        }
    }

    // Every certificate of a PEM (or DER) file's contents, in order.
    private static List<X509Certificate> certificates(byte[] contents, String path) {
        try {
            var certificates = new ArrayList<X509Certificate>();
            for (var certificate : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(contents))) {
                if (certificate instanceof X509Certificate x509)
                    certificates.add(x509);
            }
            if (certificates.isEmpty())
                throw new CryptographicException("'" + quoted(path) + "' holds no certificate.");
            return certificates;
        } catch (CertificateException e) {
            throw new CryptographicException("'" + quoted(path) + "' isn't a PEM certificate.", e);
        }
    }

    // The file's contents, read only from a trusted location and only up to MAX_FILE_BYTES; the
    // caller zeroes them where they are secret.
    private byte[] readFile(String path) {
        try {
            return TrustedFile.readAsync(Path.of(path), trust, MAX_FILE_BYTES).join();
        } catch (CompletionException e) {
            if (e.getCause() instanceof IOException io)
                throw new UncheckedIOException(io);
            if (e.getCause() instanceof RuntimeException runtime)
                throw runtime;
            throw e;
        }
    }

    private boolean isValidNow(X509Certificate certificate) {
        var now = clock.instant();
        return !now.isBefore(certificate.getNotBefore().toInstant()) && !now.isAfter(certificate.getNotAfter().toInstant());
    }

    // The operating system's store, loaded. SunMSCAPI and the Apple provider read the store when the
    // KeyStore is loaded, with no stream or password.
    private static KeyStore readStore(String type) throws GeneralSecurityException, IOException {
        var keyStore = KeyStore.getInstance(Objects.requireNonNull(type));
        keyStore.load(null, null);
        return keyStore;
    }

    // Text from configuration, a file or a certificate, as a message may quote it (LogText.quote).
    private static String quoted(Object value) {
        return LogText.quote(String.valueOf(value), LogText.MAX_QUOTED_PATH_LENGTH);
    }
}
