package io.github.runsecure.hkdfguard.cache.awssecretsmanager;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.cache.RemoteSecretCache;
import io.github.runsecure.hkdfguard.cache.SecretNameMatching;
import io.github.runsecure.hkdfguard.cache.SecretValueSink;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.function.BiConsumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.interceptor.Context;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.http.SdkHttpMethod;
import software.amazon.awssdk.http.SdkHttpRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;

/**
 * 2026-12-23 I-08: the SDK may retry below a call, and every attempt passes through the capture.
 * Only the last attempt's response decides what the fetch caches.
 */
class SecretCaptureTest {
    /** A RemoteSecretCache whose fetch is a test's: the way to get a real SecretValueSink. */
    private static final class SinkProbeCache extends RemoteSecretCache {
        private final BiConsumer<String, SecretValueSink> fetch;

        SinkProbeCache(KeyRing keyRing, BiConsumer<String, SecretValueSink> fetch) {
            super(keyRing, SecretNameMatching.EXACT, null);
            this.fetch = fetch;
        }

        @Override
        protected boolean isValidName(String name) {
            return AwsSecretsManagerSecretCacheImpl.isValidSecretName(name);
        }

        @Override
        protected void fetch(String name, SecretValueSink value) {
            fetch.accept(name, value);
        }
    }

    private final KeyRingImpl ring = TestRings.ring();

    @AfterEach
    void close() {
        ring.close();
    }

    // What the SDK passes beforeTransmission for a GetSecretValue attempt.
    private static Context.BeforeTransmission attempt(String name) {
        var request = GetSecretValueRequest.builder().secretId(name).build();
        return (Context.BeforeTransmission) Proxy.newProxyInstance(Context.BeforeTransmission.class.getClassLoader(),
                new Class<?>[] {Context.BeforeTransmission.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "request" -> request;
                    case "httpRequest" -> SdkHttpRequest.builder().method(SdkHttpMethod.POST).protocol("https").host("example.com").build();
                    default -> null;
                });
    }

    private static byte[] body(String name, String value) {
        return ("{\"Name\":\"" + name + "\",\"SecretString\":\"" + value + "\"}").getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void eachAttempt_StartsByDroppingWhatAnEarlierOneHandedOver() {
        var cache = new SinkProbeCache(ring, (name, sink) -> {
            var capture = new SecretCapture(sink);
            capture.beforeTransmission(attempt(name), new ExecutionAttributes());
            var first = body(name, "old");
            capture.capture(first, first.length);
            // The SDK retries: the second attempt's response is the one that counts.
            capture.beforeTransmission(attempt(name), new ExecutionAttributes());
            var second = body(name, "new");
            capture.capture(second, second.length);
        });

        var result = new char[16];
        assertEquals("new", new String(result, 0, cache.decrypt("db", result)));
    }

    @Test
    void aRefusedBody_DropsWhatEarlierAttemptsHandedOver() {
        var cache = new SinkProbeCache(ring, (name, sink) -> {
            var capture = new SecretCapture(sink);
            var first = body(name, "old");
            capture.capture(first, first.length);
            var refused = "{\"Name\":\"db\",\"SecretString\":".getBytes(StandardCharsets.UTF_8);
            assertThrows(RuntimeException.class, () -> capture.capture(refused, refused.length));
            assertTrue(capture.failure() != null);
        });

        assertTrue(cache.findMaxDecryptedLength("db").isEmpty());
    }
}
