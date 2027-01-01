package io.github.runsecure.hkdfguard.integration.configurationresolver;

import static io.github.runsecure.hkdfguard.integration.configurationresolver.TestSources.bytes;
import static io.github.runsecure.hkdfguard.integration.configurationresolver.TestSources.chars;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ProtectedReadOnlyCache;
import io.github.runsecure.hkdfguard.cache.ProtectedCacheImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.MetricNames;
import io.github.runsecure.hkdfguard.integration.configurationresolver.TestSources.MapValueProvider;
import io.github.runsecure.hkdfguard.integration.configurationresolver.TestSources.PlainSource;
import io.github.runsecure.hkdfguard.integration.configurationresolver.TestSources.RemoteSource;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class ResolvingProtectedCacheCollectionTest {
    private static final String RESOLVED = "Host=db.internal;Password=s3cret";

    private final KeyRingImpl ring = TestSources.ring();
    private final PlainSource source = new PlainSource()
            .with("conn", "Host=${host};Password=${password}")
            .with("host", "db.internal")
            .with("password", "s3cret");
    private final ResolvingProtectedCacheCollection collection = new ResolvingProtectedCacheCollection(ring).addTemplateSource(source);

    @AfterEach
    void closeRing() {
        ring.close();
    }

    private static Throwable failure(Supplier<? extends CompletableFuture<?>> lookup) {
        return assertThrows(CompletionException.class, () -> lookup.get().join()).getCause();
    }

    @Test
    void template_IsResolvedFromTheSources_AndCached() {
        assertEquals(RESOLVED, chars(collection, "conn"));
        assertEquals(RESOLVED, bytes(collection, "conn"));

        // Read and resolved once; every later lookup decrypts the cached result.
        assertEquals(1, source.decryptCount("conn"));
        assertEquals(1, source.decryptCount("password"));
    }

    @Test
    void template_IsResolvedByAFirstDecrypt_WithoutSizingFirst() {
        var asyncCollection = new ResolvingProtectedCacheCollection(ring).addTemplateSource(source);

        var result = new byte[64];
        assertEquals(RESOLVED, new String(result, 0, collection.decrypt("conn", result), StandardCharsets.UTF_8));
        assertEquals(RESOLVED, new String(result, 0, asyncCollection.decryptAsync("conn", result).join(), StandardCharsets.UTF_8));
    }

    @Test
    void resolvedValue_IsCachedEncrypted_NotAsTheSourcesValues() {
        // The bound of an AEAD value holding the resolved value (exact here: 32 bytes need no base64
        // padding), not the length of the template the source holds.
        var bound = collection.findMaxDecryptedLength("conn").orElseThrow();
        assertEquals(AeadValue.getMaxPlaintextLength(AeadValue.getLength(RESOLVED.length())), bound);
        assertNotEquals(source.values.get("conn").length(), bound);
    }

    @Test
    void valueWithoutItems_IsAnsweredByItsSource_WhichIsRemembered() {
        assertEquals("s3cret", chars(collection, "password"));
        assertEquals("s3cret", bytes(collection, "password"));

        // One search through the sources, then only the two findMaxDecryptedLength calls the
        // remembered source answers.
        assertEquals(3, source.lengthLookupCount("password"));
        assertEquals(3, source.decryptCount("password"));
    }

    @Test
    void missingName_IsReportedMissing() {
        assertEquals(0, collection.decrypt("absent", new byte[16]));
        assertEquals(0, collection.decrypt("absent", new char[16]));
        assertEquals(OptionalInt.empty(), collection.findMaxDecryptedLength("absent"));
        assertEquals(0, collection.decryptAsync("absent", new byte[16]).join());
        assertEquals(0, collection.decryptAsync("absent", new char[16]).join());
        assertEquals(OptionalInt.empty(), collection.findMaxDecryptedLengthAsync("absent").join());
    }

    @Test
    void sources_AreCheckedInOrder_ForNamesAndItems() {
        var first = new PlainSource().with("conn", "${password}").with("password", "first");
        var second = new PlainSource().with("conn", "ignored").with("password", "second").with("only-second", "${password}");
        var ordered = new ResolvingProtectedCacheCollection(ring).addTemplateSource(first).addTemplateSource(second);

        assertEquals("first", chars(ordered, "conn"));
        assertEquals("first", chars(ordered, "only-second"));
        assertEquals(0, second.decryptCount("conn"));
    }

    @Test
    void valueProviders_SupplyItemsAfterTheSources_GrowingTheBufferWhenNeeded() {
        var large = "x".repeat(5000);
        var mixed = new ResolvingProtectedCacheCollection(ring)
                .addTemplateSource(new PlainSource().with("conn", "Host=${host};Blob=${blob}").with("host", "from-source"))
                .addValueProvider(new MapValueProvider(Map.of("host", "ignored", "blob", large)));

        assertEquals("Host=from-source;Blob=" + large, chars(mixed, "conn"));
    }

    @Test
    void valueProviders_AreNotAnsweredByNameOnTheirOwn() {
        var providerOnly = new ResolvingProtectedCacheCollection(ring).addValueProvider(new MapValueProvider(Map.of("host", "db")));

        assertEquals(OptionalInt.empty(), providerOnly.findMaxDecryptedLength("host"));
    }

    // --- Which sources hold templates, and what a template may reference -----------------------

    @Test
    void aPlainSource_NeverHoldsATemplate_ButItsValuesFillOnes() {
        var templates = new PlainSource().with("orders.connection-string", "Host=db;Password=${db-password}");
        // Written by others, or holding raw secrets: "${admin-token}" here is text, not an item.
        var store = new PlainSource()
                .with("db-password", "p${admin-token}w")
                .with("sneaky", "${admin-token}")
                .with("admin-token", "root-token");
        var secrets = new ResolvingProtectedCacheCollection(ring).addTemplateSource(templates).add(store);

        assertEquals("${admin-token}", chars(secrets, "sneaky"));
        assertEquals("${admin-token}", bytes(secrets, "sneaky"));
        assertEquals("p${admin-token}w", chars(secrets, "db-password"));
        // Its values are inserted as they are, one level deep as ever.
        assertEquals("Host=db;Password=p${admin-token}w", chars(secrets, "orders.connection-string"));
        // Answered by the source itself: its value is never read to look for items.
        assertEquals(OptionalInt.of("${admin-token}".length()), secrets.findMaxDecryptedLengthAsync("sneaky").join());
        var before = store.decryptCount("admin-token");
        secrets.findMaxDecryptedLength("admin-token");
        assertEquals(before, store.decryptCount("admin-token"));
    }

    @Test
    @SuppressWarnings("deprecation") // addValuesOnly, which is add by another name
    void theSameValue_IsATemplate_OnlyInATemplateSource() {
        var store = new PlainSource().with("sneaky", "${admin-token}").with("admin-token", "root-token");

        assertEquals("${admin-token}", chars(new ResolvingProtectedCacheCollection(ring).add(store), "sneaky"));
        assertEquals("${admin-token}", chars(new ResolvingProtectedCacheCollection(ring).addValuesOnly(store), "sneaky"));
        assertEquals("root-token", chars(new ResolvingProtectedCacheCollection(ring).addTemplateSource(store), "sneaky"));
        // Added both ways, it is a template source.
        assertEquals("root-token", chars(new ResolvingProtectedCacheCollection(ring).add(store).addTemplateSource(store), "sneaky"));
        assertThrows(NullPointerException.class, () -> new ResolvingProtectedCacheCollection(ring).addValuesOnly(null));
        assertThrows(NullPointerException.class, () -> new ResolvingProtectedCacheCollection(ring).addTemplateSource(null));
    }

    @Test
    void lookupsInTheCollectionsOwnStore_AreNotCounted() {
        var reader = InMemoryMetricReader.create();
        var sdk = OpenTelemetrySdk.builder().setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build()).build();
        HkdfGuardTelemetry.setOpenTelemetry(sdk);
        try {
            // A source that counts nothing itself, looked up as a template, a plain value and a miss.
            assertEquals(RESOLVED, chars(collection, "conn"));
            assertEquals(RESOLVED, bytes(collection, "conn"));
            assertEquals("s3cret", chars(collection, "password"));
            assertEquals(0, collection.decryptAsync("absent", new byte[16]).join());

            assertTrue(reader.collectAllMetrics().stream().noneMatch(m -> m.getName().equals(MetricNames.Cache.OPERATIONS)));
        } finally {
            HkdfGuardTelemetry.setOpenTelemetry(null);
            sdk.close();
        }
    }

    @Test
    void allowReferences_DecidesWhatEachTemplateMayName_BeforeAnythingIsLookedUp() {
        var store = new PlainSource()
                .with("orders.connection-string", "Host=${orders.host};Password=${orders.password}")
                .with("orders.report", "token=${billing.token}")
                .with("orders.host", "db.internal")
                .with("orders.password", "s3cret")
                .with("billing.token", "b1lling");
        var asked = new HashSet<String>();
        var secrets = new ResolvingProtectedCacheCollection(ring).addTemplateSource(store).allowReferences((template, key) -> {
            asked.add(template + " -> " + key);
            var dot = template.indexOf('.');
            return dot > 0 && key.startsWith(template.substring(0, dot + 1));
        });

        assertEquals("Host=db.internal;Password=s3cret", chars(secrets, "orders.connection-string"));

        var refused = assertThrows(ConfigurationKeyException.class, () -> secrets.findMaxDecryptedLength("orders.report"));
        assertEquals(ConfigurationKeyError.NOT_ALLOWED, refused.getError());
        assertEquals("billing.token", refused.getKey());
        assertFalse(refused.getMessage().contains("billing"));
        assertEquals(0, store.decryptCount("billing.token"));
        assertEquals(0, store.lengthLookupCount("billing.token"));
        var refusedAsync = assertInstanceOf(ConfigurationKeyException.class, failure(() -> secrets.decryptAsync("orders.report", new char[64])));
        assertEquals(ConfigurationKeyError.NOT_ALLOWED, refusedAsync.getError());
        // Both names reach the policy in ASCII upper case.
        assertEquals(Set.of("ORDERS.CONNECTION-STRING -> ORDERS.HOST", "ORDERS.CONNECTION-STRING -> ORDERS.PASSWORD",
                "ORDERS.REPORT -> BILLING.TOKEN"), asked);

        // A value that isn't a template is nobody's reference: the policy isn't asked.
        assertEquals("b1lling", chars(secrets, "billing.token"));
        assertThrows(NullPointerException.class, () -> secrets.allowReferences(null));
    }

    /** Security review L-7: a deny-list policy can't be passed by spelling the name in another case. */
    @Test
    void allowReferences_SeesNamesInAsciiUpperCase_SoRespellingCantPassADenyList() {
        var store = new PlainSource()
                .with("app.config", "token=${ROOT-token}")
                .with("root-token", "r00t");
        var secrets = new ResolvingProtectedCacheCollection(ring).addTemplateSource(store)
                .allowReferences((template, key) -> !key.equals("ROOT-TOKEN"));

        var refused = assertThrows(ConfigurationKeyException.class, () -> chars(secrets, "app.config"));
        assertEquals(ConfigurationKeyError.NOT_ALLOWED, refused.getError());
        assertEquals(0, store.decryptCount("root-token"));
        assertEquals("CAF\u00e9-K", ResolvingProtectedCacheCollection.asciiUpperCase("caf\u00e9-k"));
    }

    @Test
    void allowReferences_CoversValueProviders_AndAPolicyThatThrowsFailsTheLookup() {
        var store = new PlainSource().with("greeting", "hello ${host}");
        var secrets = new ResolvingProtectedCacheCollection(ring).addTemplateSource(store).addValueProvider(new MapValueProvider(Map.of("host", "db")));
        assertEquals("hello db", chars(secrets, "greeting"));

        secrets.clear();
        secrets.allowReferences((template, key) -> false);
        assertEquals(ConfigurationKeyError.NOT_ALLOWED,
                assertThrows(ConfigurationKeyException.class, () -> chars(secrets, "greeting")).getError());

        secrets.allowReferences((template, key) -> {
            throw new IllegalStateException("policy unavailable");
        });
        assertThrows(IllegalStateException.class, () -> chars(secrets, "greeting"));
        assertInstanceOf(IllegalStateException.class, failure(() -> secrets.findMaxDecryptedLengthAsync("greeting")));
    }

    @Test
    void anEscapedItem_ReadsAsLiteralText_EvenWhenTheValueHasNoOtherItems() {
        var store = new PlainSource()
                .with("only-escaped", "pa$${ss}word")
                .with("mixed", "${host}:$${literal}")
                .with("host", "db.internal");
        var secrets = new ResolvingProtectedCacheCollection(ring).addTemplateSource(store);

        assertEquals("pa${ss}word", chars(secrets, "only-escaped"));
        assertEquals("db.internal:${literal}", chars(secrets, "mixed"));
        // The escaped names are never looked up.
        assertEquals(0, store.decryptCount("ss") + store.lengthLookupCount("ss"));
        assertEquals(0, store.decryptCount("literal") + store.lengthLookupCount("literal"));
    }

    @Test
    void aPlainSourcesValue_IsReturnedVerbatim_EscapesIncluded() {
        var secrets = new ResolvingProtectedCacheCollection(ring).add(new PlainSource().with("value", "pa$${ss}word"));

        assertEquals("pa$${ss}word", chars(secrets, "value"));
        assertEquals("p${a}ss", chars(new ResolvingProtectedCacheCollection(ring).add(new PlainSource().with("raw", "p${a}ss")), "raw"));
    }

    @Test
    void withATokenWithoutAnEscape_AValueWithoutItems_IsAnsweredUnchanged() {
        var token = new ConfigurationItemTokenBase("${", "}", null) {
        };
        var secrets = new ResolvingProtectedCacheCollection(ring, token, 64).addTemplateSource(new PlainSource().with("value", "pa$$word"));

        assertEquals("pa$$word", chars(secrets, "value"));
    }

    @Test
    void items_AreResolvedOneLevelDeep_AndEscapesApply() {
        var nested = new ResolvingProtectedCacheCollection(ring).addTemplateSource(new PlainSource()
                .with("nested", "url=${url}")
                .with("url", "jdbc://${host}/orders")
                .with("escaped", "literal $${host} and ${host}")
                .with("host", "db.internal"));

        // An item whose value is a template inserts that template's text unresolved.
        assertEquals("url=jdbc://${host}/orders", chars(nested, "nested"));
        assertEquals("literal ${host} and db.internal", chars(nested, "escaped"));
    }

    @Test
    void customToken_IsUsed() {
        var token = new ConfigurationItemTokenBase("#{", "}", null) {
        };
        var custom = new ResolvingProtectedCacheCollection(ring, token, 64)
                .addTemplateSource(new PlainSource().with("conn", "#{host} ${host}").with("host", "db"));

        assertSame(token, custom.token());
        assertEquals(64, custom.maxResolvedLength());
        assertEquals("db ${host}", chars(custom, "conn"));
    }

    @Test
    void resolvedValueLongerThanMaxResolvedLength_Throws() {
        var limited = new ResolvingProtectedCacheCollection(ring, new DefaultToken(), 16)
                .addTemplateSource(new PlainSource().with("conn", "${blob}"))
                .addValueProvider(new MapValueProvider(Map.of("blob", "x".repeat(17))));

        var error = assertThrows(IllegalStateException.class, () -> limited.decrypt("conn", new char[64]));
        assertInstanceOf(DestinationTooSmallException.class, error.getCause());
        assertInstanceOf(IllegalStateException.class, failure(() -> limited.decryptAsync("conn", new char[64])));
    }

    @Test
    void maxResolvedLength_DefaultsAndRejectsLessThanOne() {
        assertEquals(ResolvingProtectedCacheCollection.DEFAULT_MAX_RESOLVED_LENGTH, collection.maxResolvedLength());
        assertInstanceOf(DefaultToken.class, collection.token());
        assertThrows(IllegalArgumentException.class, () -> new ResolvingProtectedCacheCollection(ring, new DefaultToken(), 0));
    }

    @Test
    void templateNamingAMissingValue_Throws() {
        var broken = new ResolvingProtectedCacheCollection(ring).addTemplateSource(new PlainSource().with("conn", "${absent}"));

        var error = assertThrows(ConfigurationKeyException.class, () -> broken.decrypt("conn", new byte[64]));
        assertEquals(ConfigurationKeyError.NOT_FOUND, error.getError());
        assertThrows(ConfigurationKeyException.class, () -> broken.decrypt("conn", new char[64]));
        assertThrows(ConfigurationKeyException.class, () -> broken.findMaxDecryptedLength("conn"));
        assertInstanceOf(ConfigurationKeyException.class, failure(() -> broken.decryptAsync("conn", new byte[64])));
        assertInstanceOf(ConfigurationKeyException.class, failure(() -> broken.decryptAsync("conn", new char[64])));
        assertInstanceOf(ConfigurationKeyException.class, failure(() -> broken.findMaxDecryptedLengthAsync("conn")));
    }

    @Test
    void templateResolvingToNothing_IsReportedMissing() {
        var empty = new ResolvingProtectedCacheCollection(ring)
                .addTemplateSource(new PlainSource().with("conn", "${empty}"))
                .addValueProvider(new MapValueProvider(Map.of("empty", "")));

        assertEquals(OptionalInt.empty(), empty.findMaxDecryptedLength("conn"));
        assertEquals(0, empty.decrypt("conn", new char[16]));
    }

    @Test
    void resolvedValue_IsKeptUntilInvalidated() {
        assertEquals(RESOLVED, chars(collection, "conn"));

        source.with("password", "rotated");
        assertEquals(RESOLVED, chars(collection, "conn"));

        assertTrue(collection.invalidate("conn"));
        assertEquals("Host=db.internal;Password=rotated", chars(collection, "conn"));
        assertFalse(collection.invalidate("never-looked-up"));
    }

    @Test
    void invalidate_ForgetsWhichSourceHoldsAPlainValue() {
        var first = new PlainSource();
        var second = new PlainSource().with("password", "second");
        var ordered = new ResolvingProtectedCacheCollection(ring).addTemplateSource(first).addTemplateSource(second);
        assertEquals("second", chars(ordered, "password"));

        first.with("password", "first");
        assertEquals("second", chars(ordered, "password"));

        assertTrue(ordered.invalidate("password"));
        assertEquals("first", chars(ordered, "password"));
    }

    // name in its i-th ASCII-case spelling: bit j of i upper-cases letter j.
    private static String spelling(String name, int i) {
        var spelled = new StringBuilder(name);
        for (var j = 0; j < name.length(); j++)
            if ((i >> j & 1) != 0)
                spelled.setCharAt(j, Character.toUpperCase(name.charAt(j)));
        return spelled.toString();
    }

    @Test
    void invalidate_ForgetsEverySpellingOfTheName() {
        var cased = new PlainSource().with("password", "s3cret").with("host", "h").with("conns", "${host}");
        for (var name : Set.of("conn", "Conn", "CONN"))
            cased.with(name, "${password}");
        for (var name : Set.of("host", "Host"))
            cased.with(name, "db");
        var collection = new ResolvingProtectedCacheCollection(ring).addTemplateSource(cased);
        for (var name : cased.values.keySet())
            chars(collection, name);

        cased.with("password", "rotated");
        assertTrue(collection.invalidate("cOnN"));
        for (var name : Set.of("conn", "Conn", "CONN"))
            assertEquals("rotated", chars(collection, name));

        var lookups = cased.lengthLookupCount("Host");
        assertTrue(collection.invalidate("HOST"));
        assertFalse(collection.invalidate("HOST"));
        chars(collection, "Host");
        assertTrue(cased.lengthLookupCount("Host") > lookups);
        assertEquals(1, cased.decryptCount("conns"));
    }

    /** Security review P-10: one value can't be cached once for every way of writing its name. */
    @Test
    void spellingsOfOneName_AreKeptUpToALimit_TheOldestForgottenFirst() {
        var max = ResolvingProtectedCacheCollection.MAX_CACHED_SPELLINGS;
        var cased = new PlainSource().with("value", "v");
        for (var i = 0; i <= max; i++)
            cased.with(spelling("template", i), "${value}").with(spelling("literal", i), "x");
        var collection = new ResolvingProtectedCacheCollection(ring).addTemplateSource(cased);
        var result = new byte[16];
        for (var name : Set.of("template", "literal"))
            for (var i = 0; i <= max; i++)
                collection.decrypt(spelling(name, i), result);

        for (var i = max; i >= 0; i--) {
            collection.decrypt(spelling("template", i), result);
            assertEquals(i == 0 ? 2 : 1, cased.decryptCount(spelling("template", i)), "spelling " + i);
            collection.decrypt(spelling("literal", i), result);
            assertEquals(i == 0 ? 2 : 1, cased.lengthLookupCount(spelling("literal", i)), "spelling " + i);
        }
    }

    @Test
    void clear_ForgetsEverything() {
        chars(collection, "conn");
        chars(collection, "host");

        source.with("host", "db2").with("password", "rotated");
        collection.clear();

        assertEquals("Host=db2;Password=rotated", chars(collection, "conn"));
        assertEquals("db2", chars(collection, "host"));
    }

    @Test
    void invalidateDuringAResolve_KeepsItsResultOutOfTheCache() {
        // Run as the resolver sizes the value: a real cache can't change a value between sizing and
        // decrypting it, but can between two lookups.
        source.onFirstLookup("password", () -> {
            source.with("password", "rotated");
            collection.invalidate("conn");
        });

        // The first resolution read the old value, so it is dropped and the lookup resolves again.
        var result = new char[64];
        assertEquals("Host=db.internal;Password=rotated", new String(result, 0, collection.decrypt("conn", result)));
        assertEquals(2, source.decryptCount("conn"));

        assertEquals("Host=db.internal;Password=rotated", new String(result, 0, collection.decrypt("conn", result)));
        assertEquals(2, source.decryptCount("conn"));
    }

    @Test
    void invalidateDuringAPlainLookup_DoesNotRememberTheSource() {
        source.onFirstLookup("host", collection::clear);

        assertEquals("db.internal", chars(collection, "host"));
        var lookups = source.lengthLookupCount("host");

        assertEquals("db.internal", chars(collection, "host"));
        assertEquals(lookups + 1, source.lengthLookupCount("host"));
    }

    @Test
    void names_MatchExactly_EvenWhereTheResolvedStoreIgnoresCase() {
        var cased = new ResolvingProtectedCacheCollection(ring).addTemplateSource(new PlainSource()
                .with("Db", "upper ${value}")
                .with("db", "lower ${value}")
                .with("a!b", "bang ${value}")
                .with("aB", "camel ${value}")
                .with("app/Db-1", "path ${value}")
                .with("value", "v"));

        assertEquals("upper v", chars(cased, "Db"));
        assertEquals("lower v", chars(cased, "db"));
        assertEquals("bang v", chars(cased, "a!b"));
        assertEquals("camel v", chars(cased, "aB"));
        assertEquals("path v", chars(cased, "app/Db-1"));
        assertEquals("upper v", chars(cased, "Db"));
    }

    @Test
    void storeKey_IsInjective_AndHasNoLowerCaseAscii() {
        var keys = new HashSet<String>();
        for (var name : new String[] {"Db", "db", "DB", "!D!B", "a!b", "A!B", "!", "!!", "", "café"}) {
            var key = ResolvingProtectedCacheCollection.storeKey(name);
            assertTrue(keys.add(key), name);
            assertTrue(key.chars().noneMatch(c -> c >= 'a' && c <= 'z'), key);
        }
        assertSame("DB-1", ResolvingProtectedCacheCollection.storeKey("DB-1"));
    }

    @Test
    void asyncLookups_ResolveFromARemoteSource_WithoutBlockingFetches() {
        var remote = new RemoteSource();
        remote.with("conn", "Host=${host};Password=${password}")
                .with("host", "db.internal")
                .with("password", "s3cret")
                .with("plain", "value");
        var remoteCollection = new ResolvingProtectedCacheCollection(ring).addTemplateSource(remote);

        var maxLength = remoteCollection.findMaxDecryptedLengthAsync("conn").join().orElseThrow();
        var chars = new char[maxLength];
        var bytes = new byte[maxLength];

        assertEquals(RESOLVED, new String(chars, 0, remoteCollection.decryptAsync("conn", chars).join()));
        assertEquals(RESOLVED, new String(bytes, 0, remoteCollection.decryptAsync("conn", bytes).join(), StandardCharsets.UTF_8));
        assertEquals(OptionalInt.of(maxLength), remoteCollection.findMaxDecryptedLengthAsync("conn").join());

        // A plain value, found and then remembered.
        assertTrue(remoteCollection.findMaxDecryptedLengthAsync("plain").join().isPresent());
        assertEquals("value", new String(chars, 0, remoteCollection.decryptAsync("plain", chars).join()));
        assertEquals("value", new String(bytes, 0, remoteCollection.decryptAsync("plain", bytes).join(), StandardCharsets.UTF_8));

        // Every value was fetched asynchronously.
        assertEquals(Set.of(), remote.blockingFetches);
        assertEquals(Set.of("conn", "host", "password", "plain"), remote.asyncFetches);
    }

    @Test
    void asyncLookup_AfterTheTemplateWasInvalidated_ResolvesAgain() {
        assertTrue(collection.findMaxDecryptedLengthAsync("conn").join().isPresent());

        source.with("password", "rotated");
        collection.invalidate("conn");

        var result = new char[64];
        assertEquals("Host=db.internal;Password=rotated", new String(result, 0, collection.decryptAsync("conn", result).join()));
    }

    @Test
    void realCaches_CanBeSources() {
        var secrets = new ProtectedCacheImpl(ring);
        secrets.add("db-password", "s3cret".toCharArray());
        secrets.add("conn", "Password=${db-password}".toCharArray());
        var real = new ResolvingProtectedCacheCollection(ring).addTemplateSource(secrets);

        assertEquals("Password=s3cret", chars(real, "conn"));
        assertEquals("s3cret", bytes(real, "db-password"));
    }

    @Test
    void sourceThatThrows_FailsTheLookup() {
        var failing = new ResolvingProtectedCacheCollection(ring).addTemplateSource(new ThrowingSource());

        assertThrows(IllegalStateException.class, () -> failing.decrypt("conn", new char[8]));
        assertInstanceOf(IllegalStateException.class, failure(() -> failing.decryptAsync("conn", new char[8])));
        assertInstanceOf(IllegalStateException.class, failure(() -> failing.findMaxDecryptedLengthAsync("conn")));
    }

    @Test
    void sourceThatThrowsWhileATemplateIsSized_FailsTheLookup_AndTheTemplateIsZeroed() {
        // Holds the template, hands it over, then fails when asked about the first value it names.
        var templates = new java.util.concurrent.CopyOnWriteArrayList<byte[]>();
        var failing = new PlainSource() {
            @Override
            public int decrypt(String name, byte[] result) {
                if (name.equals("conn"))
                    templates.add(result);
                return super.decrypt(name, result);
            }

            @Override
            public OptionalInt findMaxDecryptedLength(String name) {
                if (name.equals("host"))
                    throw new IllegalStateException("the store is down");
                return super.findMaxDecryptedLength(name);
            }
        }.with("conn", "Host=${host};Password=literal-s3cret");
        var resolving = new ResolvingProtectedCacheCollection(ring).addTemplateSource(failing);

        assertThrows(IllegalStateException.class, () -> resolving.decrypt("conn", new char[64]));
        assertInstanceOf(IllegalStateException.class, failure(() -> resolving.decryptAsync("conn", new char[64])));

        assertEquals(2, templates.size());
        for (var template : templates)
            assertArrayEquals(new byte[template.length], template, "the decrypted template was left in memory");
    }

    @Test
    void sensitiveLogging_IncludesTheName() {
        var previous = HkdfGuardTelemetry.CACHE.isSensitiveLoggingEnabled();
        HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(true);
        try {
            assertEquals("s3cret", chars(collection, "password"));
            assertEquals(6, collection.decryptAsync("password", new char[16]).join());
        } finally {
            HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(previous);
        }
    }

    @Test
    void members_RejectNullArguments() {
        assertThrows(NullPointerException.class, () -> new ResolvingProtectedCacheCollection(null));
        assertThrows(NullPointerException.class, () -> new ResolvingProtectedCacheCollection(ring, null, 1));
        assertThrows(NullPointerException.class, () -> collection.add(null));
        assertThrows(NullPointerException.class, () -> collection.addValueProvider(null));
        assertThrows(NullPointerException.class, () -> collection.invalidate(null));
        assertThrows(NullPointerException.class, () -> collection.decrypt(null, new byte[1]));
        assertThrows(NullPointerException.class, () -> collection.decrypt("conn", (char[]) null));
        assertThrows(NullPointerException.class, () -> collection.findMaxDecryptedLength(null));

        // The asynchronous members report it through their future.
        assertInstanceOf(NullPointerException.class, failure(() -> collection.decryptAsync(null, new byte[1])));
        assertInstanceOf(NullPointerException.class, failure(() -> collection.decryptAsync("conn", (char[]) null)));
        assertInstanceOf(NullPointerException.class, failure(() -> collection.findMaxDecryptedLengthAsync(null)));
    }

    private static final class ThrowingSource implements ProtectedReadOnlyCache {
        @Override
        public int decrypt(String name, byte[] result) {
            throw new IllegalStateException("unreachable");
        }

        @Override
        public int decrypt(String name, char[] result) {
            throw new IllegalStateException("unreachable");
        }

        @Override
        public OptionalInt findMaxDecryptedLength(String name) {
            throw new IllegalStateException("unreachable");
        }
    }
    @Test
    void aResolvedValueUnderARetiredKey_IsResolvedAgain_FromTheCurrentValues() {
        try (var retiring = new RetiringRing()) {
            var templates = new PlainSource()
                    .with("conn", "Host=${host};Password=${password}")
                    .with("host", "db.internal")
                    .with("password", "first");
            var collection = new ResolvingProtectedCacheCollection(retiring).addTemplateSource(templates);
            assertEquals("Host=db.internal;Password=first", chars(collection, "conn"));

            // Kept until invalidated, so a changed item is not picked up yet...
            templates.with("password", "second");
            assertEquals("Host=db.internal;Password=first", chars(collection, "conn"));

            // ...but once its key retires the resolved value can't be read, so it is resolved again.
            retiring.rotate();
            retiring.retireSuperseded();
            assertEquals("Host=db.internal;Password=second", chars(collection, "conn"));

            var result = new char[64];
            assertEquals("Host=db.internal;Password=second",
                    new String(result, 0, collection.decryptAsync("conn", result).join()));
        }
    }
}
