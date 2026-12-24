package io.github.runsecure.hkdfguard.springboot;

import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.ManagedCryptoProviderFactory;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.RedactedException;
import io.github.runsecure.hkdfguard.options.HkdfGuardOptions;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import java.lang.reflect.InvocationTargetException;
import java.util.Collection;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.CompletionException;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.env.Environment;

/**
 * Builds the application's key ring from {@code hkdfguard.*} properties - the Spring Boot
 * counterpart of the .NET {@code AddKeyRingAsync} registration.
 *
 * <ul>
 * <li>{@link HkdfGuardOptions} is bound from {@code hkdfguard.*}. An unknown property under that
 * prefix fails startup, so a misspelt setting never silently falls back to a default.</li>
 * <li>The ring is built only when {@code hkdfguard.service-name} is set, after
 * {@link HkdfGuardOptions#requireValid()} - every configuration problem is reported at startup, at
 * once. The context closes the ring at shutdown.</li>
 * <li>Any other {@code hkdfguard.*} property set without {@code hkdfguard.service-name} fails
 * startup, unless the application declares its own {@link KeyRing}: key files that are configured
 * but never loaded would otherwise go unnoticed until the first decrypt.</li>
 * <li>The crypto provider factory is the native library's {@code NativeCryptoProviderFactory}
 * when hkdfguard-native is available (Java 25, run with {@code --enable-native-access=ALL-UNNAMED}),
 * and otherwise the managed one, which holds ephemeral keys in this process and can't open key
 * files: only the native library reads them. Key files or native ephemeral keys configured without
 * the native factory fail startup, naming hkdfguard-native. The format provider is the ring's
 * default.</li>
 * </ul>
 *
 * <p>Declaring a bean of any of these types - {@link HkdfGuardOptions},
 * {@link CryptoProviderFactory}, {@link KeyRing}, or an {@link EncryptedFormatProvider} - replaces or
 * supplies that part.
 */
@AutoConfiguration
@ConditionalOnClass(KeyRingBuilder.class)
public class HkdfGuardAutoConfiguration {
    /** The property prefix the options bind from. */
    public static final String PREFIX = "hkdfguard";

    private static final int MAX_PROPERTIES_SHOWN = 10;

    static final String NATIVE_FACTORY_CLASS = "io.github.runsecure.hkdfguard.nativelib.NativeCryptoProviderFactory";

    /** Created by Spring; applications don't construct it. */
    public HkdfGuardAutoConfiguration() {
    }

    /**
     * @return options for Spring to bind {@code hkdfguard.*} onto; unknown properties are rejected
     */
    @Bean
    @ConditionalOnMissingBean
    @ConfigurationProperties(prefix = PREFIX, ignoreUnknownFields = false)
    public HkdfGuardOptions hkdfGuardOptions() {
        return new HkdfGuardOptions();
    }

    /**
     * Fails startup when {@code hkdfguard.*} properties are set but
     * {@code hkdfguard.service-name} isn't, and the application declares no {@link KeyRing} of its
     * own: no ring would be built, and nothing else would say so. Never lazy, so that it also runs
     * under {@code spring.main.lazy-initialization}.
     *
     * @param environment the application's configuration
     * @param beans       tells whether the application declares its own key ring
     * @return a marker that the check passed
     * @throws IllegalStateException the properties are set without a service name; the message
     *                               lists them
     */
    @Bean
    @Lazy(false)
    public ServiceNameCheck hkdfGuardServiceNameCheck(Environment environment, ListableBeanFactory beans) {
        if (ServiceNameSet.isSet(environment))
            return new ServiceNameCheck();
        // The application's own ring: its properties, if any, are the application's to use.
        if (beans.getBeanNamesForType(KeyRing.class, false, false).length > 0)
            return new ServiceNameCheck();

        var set = new TreeSet<String>();
        Binder.get(environment).bind(PREFIX, Bindable.mapOf(String.class, Object.class))
                .ifBound(properties -> collect(PREFIX, properties, set));
        if (set.isEmpty())
            return new ServiceNameCheck();

        var shown = set.stream().limit(MAX_PROPERTIES_SHOWN).map(LogText::quote).collect(Collectors.joining(", "));
        throw new IllegalStateException("hkdfguard.service-name is not set, so no key ring would be built, but other hkdfguard.* properties are: "
                + shown + (set.size() > MAX_PROPERTIES_SHOWN ? " and " + (set.size() - MAX_PROPERTIES_SHOWN) + " more" : "")
                + ". Set hkdfguard.service-name, remove those properties, or declare your own KeyRing bean.");
    }

    // The names of the properties bound under prefix, each as its property source would spell it.
    private static void collect(String prefix, Object value, TreeSet<String> names) {
        if (value instanceof Map<?, ?> map && !map.isEmpty()) {
            map.forEach((key, member) -> collect(prefix + "." + key, member, names));
        } else if (value instanceof Collection<?> list && !list.isEmpty()) {
            var index = 0;
            for (var member : list)
                collect(prefix + "[" + index++ + "]", member, names);
        } else {
            names.add(prefix);
        }
    }

    /** Marks that {@link #hkdfGuardServiceNameCheck} passed; it holds nothing. */
    public static final class ServiceNameCheck {
        private ServiceNameCheck() {
        }
    }

    /**
     * The Spring counterpart of ProcessHardeningOption.ALLOW_DEBUGGING: true turns
     * {@link #hkdfGuardHeapDumpEndpointCheck}'s refusal into a warning, for development. Outside the
     * {@code hkdfguard} prefix, which binds {@link HkdfGuardOptions} alone.
     */
    public static final String ALLOW_DEBUGGING_PROPERTY = "hkdfguard-hardening.allow-debugging";

    static final String HEAP_DUMP_ENDPOINT_CLASS = "org.springframework.boot.actuate.management.HeapDumpWebEndpoint";

    private static final Logger LOGGER = LoggerFactory.getLogger(HkdfGuardAutoConfiguration.class);

    /**
     * Fails startup when Spring Boot Actuator's {@code heapdump} endpoint is available - enabled and
     * exposed, over the web or Cloud Foundry - unless {@value #ALLOW_DEBUGGING_PROPERTY} is true, which
     * logs a warning instead. Whoever reaches the endpoint downloads the whole heap: plaintexts,
     * decrypted secrets and managed keys' DEKs, which process hardening keeps from other processes.
     * Actuator declares the endpoint's bean only when it is available, so its declaration is what is
     * checked. Never lazy, so that it also runs under {@code spring.main.lazy-initialization}.
     *
     * @param environment the application's configuration
     * @param beans       tells whether Actuator declared the endpoint
     * @param context     the application's class loader
     * @return a marker that the check passed
     * @throws IllegalStateException the endpoint is available and debugging isn't allowed
     */
    @Bean
    @Lazy(false)
    public HeapDumpEndpointCheck hkdfGuardHeapDumpEndpointCheck(Environment environment, ListableBeanFactory beans, ApplicationContext context) {
        Class<?> endpoint;
        try {
            endpoint = Class.forName(HEAP_DUMP_ENDPOINT_CLASS, false, context.getClassLoader());
        } catch (ClassNotFoundException | LinkageError e) {
            return new HeapDumpEndpointCheck(); // no Actuator
        }
        if (beans.getBeanNamesForType(endpoint, true, false).length == 0)
            return new HeapDumpEndpointCheck();

        var problem = "Spring Boot Actuator's heapdump endpoint is available: whoever reaches it downloads the whole heap, plaintexts and"
                + " decrypted secrets included";
        if (!environment.getProperty(ALLOW_DEBUGGING_PROPERTY, Boolean.class, false))
            throw new IllegalStateException(problem + ". Remove heapdump from management.endpoints.web.exposure.include, or set"
                    + " management.endpoint.heapdump.access=none; or set " + ALLOW_DEBUGGING_PROPERTY + "=true to start anyway in development.");
        LOGGER.warn("{}. Starting anyway, as {}=true; don't use it in production.", problem, ALLOW_DEBUGGING_PROPERTY);
        return new HeapDumpEndpointCheck();
    }

    /** Marks that {@link #hkdfGuardHeapDumpEndpointCheck} passed; it holds nothing. */
    public static final class HeapDumpEndpointCheck {
        private HeapDumpEndpointCheck() {
        }
    }

    /**
     * The native library's factory when hkdfguard-native is on the class path, else the managed one.
     * The native one is created by name: this starter targets Java 21 and hkdfguard-native needs
     * Java 25, so on an older runtime (or without hkdfguard-native) its class doesn't load and the
     * managed factory is used.
     *
     * @param context supplies the application's class loader
     * @return the native factory, or the managed one
     * @throws IllegalStateException the native factory is there but could not be created
     */
    @Bean
    @ConditionalOnMissingBean
    public CryptoProviderFactory hkdfGuardCryptoProviderFactory(ApplicationContext context) {
        Class<? extends CryptoProviderFactory> type;
        try {
            type = Class.forName(NATIVE_FACTORY_CLASS, true, context.getClassLoader()).asSubclass(CryptoProviderFactory.class);
        } catch (ClassNotFoundException | LinkageError e) {
            return new ManagedCryptoProviderFactory();
        }
        try {
            return type.getConstructor().newInstance();
        } catch (InvocationTargetException e) {
            // The constructor's own failure - a native library that's missing or fails
            // verification - is the one worth reporting.
            if (e.getCause() instanceof RuntimeException cause)
                throw cause;
            throw new IllegalStateException("The native crypto provider factory could not be created.", e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("The native crypto provider factory could not be created.", e);
        }
    }

    /**
     * Validates the options and builds the ring from them. Building opens every key file through
     * the native library, so a key file or KEK that is missing or refused fails startup rather than
     * the first decrypt - even under {@code spring.main.lazy-initialization}, since the ring is
     * never lazy. Built whenever {@code hkdfguard.service-name} has text, "false" included.
     *
     * @param options         the bound options
     * @param factory         the crypto provider factory, native when hkdfguard-native is available
     * @param formatProvider  a format provider, if the application declares one
     * @return the built ring, closed with the context
     * @throws io.github.runsecure.hkdfguard.options.OptionsValidationException the options are
     *                                                                          invalid; it lists every
     *                                                                          problem
     * @throws IllegalStateException key files or native ephemeral keys are configured with the
     *                               managed factory, which can't open them; or building failed
     */
    @Bean(destroyMethod = "close")
    @Lazy(false)
    @ConditionalOnMissingBean(KeyRing.class)
    @Conditional(ServiceNameSet.class)
    public KeyRingImpl hkdfGuardKeyRing(HkdfGuardOptions options, CryptoProviderFactory factory,
                                        ObjectProvider<EncryptedFormatProvider> formatProvider) {
        options.requireValid();

        if (factory instanceof ManagedCryptoProviderFactory) {
            if (!options.getKeyFiles().isEmpty())
                throw new IllegalStateException("hkdfguard.key-files are configured, but only the native library opens key files. Add "
                        + "hkdfguard-native and run on Java 25 with --enable-native-access=ALL-UNNAMED, or declare a CryptoProviderFactory bean.");
            if (options.getEphemeralKeyStorage() == EphemeralKeyStorage.NATIVE && !options.getEphemeralKeys().isEmpty())
                throw new IllegalStateException("hkdfguard.ephemeral-key-storage is native, but only the native library holds native ephemeral "
                        + "keys. Add hkdfguard-native and run on Java 25 with --enable-native-access=ALL-UNNAMED, set "
                        + "hkdfguard.ephemeral-key-storage to managed, or declare a CryptoProviderFactory bean.");
        }

        var builder = options.applyTo(new KeyRingBuilder()).withCryptoProviderFactory(factory);
        formatProvider.ifAvailable(builder::withFormatProvider);
        try {
            return builder.buildAsync().join();
        } catch (CompletionException e) {
            throw buildFailure(e.getCause());
        }
    }

    /**
     * What startup fails with when the ring can't be built. Spring Boot logs a failed startup itself,
     * every message in the chain included - and these name key files, services, and what a remote
     * service answered. So only while sensitive logging is on is it the failure itself (a checked
     * one wrapped); else an IllegalStateException naming the failure's types, its cause a
     * {@link RedactedException}.
     */
    static RuntimeException buildFailure(Throwable cause) {
        if (HkdfGuardTelemetry.isAnySensitiveLoggingEnabled()) {
            if (cause instanceof RuntimeException runtime)
                return runtime;
            return new IllegalStateException("The HkdfGuard key ring could not be built: " + cause.getMessage(), cause);
        }
        return new IllegalStateException("The HkdfGuard key ring could not be built (" + RedactedException.describe(cause)
                + "). Its message names key files, services and what a remote service answered, so it is shown only while sensitive"
                + " logging is on: call HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true) before the application starts.",
                RedactedException.of(cause));
    }
}
