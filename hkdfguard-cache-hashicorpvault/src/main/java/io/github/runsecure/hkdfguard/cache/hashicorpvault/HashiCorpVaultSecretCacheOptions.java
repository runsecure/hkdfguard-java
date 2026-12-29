package io.github.runsecure.hkdfguard.cache.hashicorpvault;

import io.github.runsecure.hkdfguard.cache.RemoteSecretCacheOptions;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.VaultConnectionOptions;
import java.util.Objects;

/**
 * Which KV secrets engine a {@link HashiCorpVaultSecretCacheImpl} reads, and how it connects.
 * Immutable: build one with {@link #builder()}. The values are checked by the cache's constructor,
 * not here, so an options object can be built up in any order.
 * <p>
 * {@link #tls()} takes PEM, or password-protected key stores whose passwords are protected by a
 * protector on the key ring.
 */
public final class HashiCorpVaultSecretCacheOptions extends VaultConnectionOptions {
    private final String mountPath;
    private final boolean allowReservedMountSegments;
    private final VaultKvVersion kvVersion;
    private final String defaultKey;
    private final RemoteSecretCacheOptions cache;

    private HashiCorpVaultSecretCacheOptions(Builder builder) {
        super(builder);
        mountPath = builder.mountPath;
        allowReservedMountSegments = builder.allowReservedMountSegments;
        kvVersion = builder.kvVersion;
        defaultKey = builder.defaultKey;
        cache = builder.cache;
    }

    /** A builder holding the defaults. */
    public static Builder builder() {
        return new Builder();
    }

    /** A builder holding these options, to change some of them. */
    public Builder toBuilder() {
        return copyConnectionTo(new Builder())
                .mountPath(mountPath)
                .allowReservedMountSegments(allowReservedMountSegments)
                .kvVersion(kvVersion)
                .defaultKey(defaultKey)
                .cache(cache);
    }

    /** Where the KV secrets engine is mounted, e.g. "secret" (the default) or "kv/team-a". */
    public String mountPath() {
        return mountPath;
    }

    /**
     * Whether {@link #mountPath()} may hold sys, auth or identity as a segment after the first, as
     * in "team/sys": for an engine really mounted there. Off by default, since under Vault
     * Enterprise and HCP Vault "admin/sys" is namespace admin's sys API; the first segment is
     * refused regardless (see VaultHttp.checkSecretsMountPath). With KV version 1 it also lets a
     * secret name hold sys, auth or identity as a segment, which otherwise fails to read: the name goes
     * straight after the mount path, and "admin" then "sys/..." is namespace admin's sys API too
     * (see VaultHttp.checkSecretPathAfterMount).
     */
    public boolean allowReservedMountSegments() {
        return allowReservedMountSegments;
    }

    /** The engine's version. Default {@link VaultKvVersion#V2}. */
    public VaultKvVersion kvVersion() {
        return kvVersion;
    }

    /**
     * The key read from a secret looked up without one: "myapp/db" reads this key of the secret at
     * myapp/db, while "myapp/db#password" reads its password key. Default "value".
     */
    public String defaultKey() {
        return defaultKey;
    }

    /**
     * How long fetched secrets and misses are kept, and how long a fetch may take across every
     * retry. Default {@link RemoteSecretCacheOptions#defaults()}.
     */
    public RemoteSecretCacheOptions cache() {
        return cache;
    }

    /** Builds a {@link HashiCorpVaultSecretCacheOptions}; every value starts at its default. */
    public static final class Builder extends VaultConnectionOptions.Builder<Builder> {
        private String mountPath = "secret";
        private boolean allowReservedMountSegments;
        private VaultKvVersion kvVersion = VaultKvVersion.V2;
        private String defaultKey = "value";
        private RemoteSecretCacheOptions cache = RemoteSecretCacheOptions.defaults();

        private Builder() {
        }

        @Override
        protected Builder self() {
            return this;
        }

        /** See {@link HashiCorpVaultSecretCacheOptions#mountPath()}. */
        public Builder mountPath(String mountPath) {
            this.mountPath = mountPath;
            return this;
        }

        /** See {@link HashiCorpVaultSecretCacheOptions#allowReservedMountSegments()}. */
        public Builder allowReservedMountSegments(boolean allowReservedMountSegments) {
            this.allowReservedMountSegments = allowReservedMountSegments;
            return this;
        }

        /**
         * See {@link HashiCorpVaultSecretCacheOptions#kvVersion()}.
         *
         * @throws NullPointerException kvVersion is null
         */
        public Builder kvVersion(VaultKvVersion kvVersion) {
            this.kvVersion = Objects.requireNonNull(kvVersion, "kvVersion");
            return this;
        }

        /** See {@link HashiCorpVaultSecretCacheOptions#defaultKey()}. */
        public Builder defaultKey(String defaultKey) {
            this.defaultKey = defaultKey;
            return this;
        }

        /**
         * See {@link HashiCorpVaultSecretCacheOptions#cache()}.
         *
         * @throws NullPointerException cache is null
         */
        public Builder cache(RemoteSecretCacheOptions cache) {
            this.cache = Objects.requireNonNull(cache, "cache");
            return this;
        }

        public HashiCorpVaultSecretCacheOptions build() {
            return new HashiCorpVaultSecretCacheOptions(this);
        }
    }
}
