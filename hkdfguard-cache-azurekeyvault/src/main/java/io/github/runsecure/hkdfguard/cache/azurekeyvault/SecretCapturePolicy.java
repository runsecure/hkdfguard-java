package io.github.runsecure.hkdfguard.cache.azurekeyvault;

import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpHeaders;
import com.azure.core.http.HttpPipelineCallContext;
import com.azure.core.http.HttpPipelineNextPolicy;
import com.azure.core.http.HttpPipelineNextSyncPolicy;
import com.azure.core.http.HttpPipelinePosition;
import com.azure.core.http.HttpResponse;
import com.azure.core.http.policy.HttpPipelinePolicy;
import com.azure.core.util.BinaryData;
import com.azure.core.util.Context;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.cache.ErrorResponseBody;
import io.github.runsecure.hkdfguard.cache.SecretJsonBody;
import io.github.runsecure.hkdfguard.cache.SecretValueSink;
import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Takes the secret out of a Get Secret response before SecretClient can turn it into a String. Acts
 * only on a request whose Context holds a {@link Capture} (see {@link #context}); every other request
 * passes through untouched, so a client built from the same builder reads secrets as usual.
 * <p>
 * For a capturing request it turns azure-core's eager reading of the response off, so the HTTP
 * client hands over the body as a stream rather than reading it into an array of its own first.
 * (SecretClient's Get Secret doesn't ask for eager reading today; the policy says so explicitly,
 * so that a later SDK which does can't buffer the secret out of reach.) A 200's body is then read
 * straight into {@link SecretJsonBody}'s buffer, its {@code value} handed to the capture's sink, and
 * SecretClient is given the body with {@code value} blanked. An HTTP client that buffers the body
 * regardless hands it over as an array this policy can reach, and that array is zeroed once the
 * value is taken out; a body that isn't buffered is collected piece by piece into an array of the
 * policy's own, under the size limit, never into one of azure-core's.
 * <p>
 * It runs once per attempt (PER_RETRY), and each attempt starts by clearing the sink, so only the
 * last attempt's response can leave a value there: a body refused on one attempt can't be cached
 * under a later attempt's 404, and a retry of a refused body starts afresh. Any other status's body is read up to
 * {@link ErrorResponseBody#MAX_BODY_LENGTH} bytes, the rest left unread, and handed to SecretClient
 * for its error handling - which quotes it whole in the exception's message, so azure-core's own
 * buffering, which has no limit, isn't used. A 401
 * whose challenge asks for a token to anything but the vault's own service is refused first (see
 * {@link KeyVaultResponses#requireVaultsChallenge}). A 404 is also looked at, to tell the fetch whether it is Key
 * Vault's own (see {@link KeyVaultResponses#isSecretNotFound}). The asynchronous pipeline, which
 * the cache's own client never takes, collects the body under the same size limit.
 */
final class SecretCapturePolicy implements HttpPipelinePolicy {
    /** The Context key a fetch's {@link Capture} travels under. */
    static final String CAPTURE_KEY = "io.github.runsecure.hkdfguard.cache.azurekeyvault.capture";

    // azure-core's own key (HttpUtils.AZURE_EAGERLY_READ_RESPONSE, which isn't exported): a REST
    // method that sets it true has the HTTP client read the whole body into an array.
    static final String EAGERLY_READ_RESPONSE = "azure-eagerly-read-response";

    static final SecretCapturePolicy INSTANCE = new SecretCapturePolicy();

    private SecretCapturePolicy() {
    }

    /** One fetch's sink, and whether its response reached it. */
    static final class Capture {
        private final SecretValueSink sink;
        private volatile boolean captured;
        private volatile boolean secretNotFound;

        Capture(SecretValueSink sink) {
            this.sink = Objects.requireNonNull(sink, "sink");
        }

        /**
         * Starts an attempt: drops whatever an earlier attempt of the same fetch handed over, so
         * only the last attempt's response decides what the fetch caches.
         */
        void startAttempt() {
            captured = false;
            secretNotFound = false;
            sink.discard();
        }

        /**
         * Drops what a refused response handed over. Quiet when the fetch has already returned
         * (it caches nothing more then), so the refusal itself is what propagates.
         */
        void discardRefused() {
            try {
                sink.discard();
            } catch (IllegalStateException e) {
                // The fetch has returned: the sink takes and keeps nothing more.
            }
        }

        /** Whether the last attempt's 200 response passed through this policy, so its value, if any, went to the sink. */
        boolean captured() {
            return captured;
        }

        /**
         * Whether the last response that passed through this policy was Key Vault's own 404 for a
         * secret that doesn't exist, rather than some other 404 (a proxy's, a gateway's).
         */
        boolean secretNotFound() {
            return secretNotFound;
        }
    }

    /** The Context of a request whose secret goes to {@code capture}. */
    static Context context(Capture capture) {
        return new Context(CAPTURE_KEY, capture);
    }

    @Override
    public HttpPipelinePosition getPipelinePosition() {
        return HttpPipelinePosition.PER_RETRY;
    }

    @Override
    public HttpResponse processSync(HttpPipelineCallContext context, HttpPipelineNextSyncPolicy next) {
        var capture = streamed(context);
        if (capture == null)
            return next.processSync();

        // This policy runs once per attempt: a retry starts from an empty sink.
        capture.startAttempt();
        var response = next.processSync();
        if (response.getStatusCode() != 200) {
            var error = errorResponse(response);
            capture.secretNotFound = error.status == 404 && KeyVaultResponses.isSecretNotFound(error.body);
            return error;
        }

        try (response) {
            var body = response.getBodyAsBinaryData();
            byte[] redacted;
            if (body.isReplayable()) {
                // Already in memory: azure-core's own array, for a body the HTTP client buffered.
                var bytes = body.toBytes();
                try {
                    redacted = SecretJsonBody.capture(new ByteArrayInputStream(bytes), capture.sink, "value");
                } finally {
                    ArrayUtility.zeroMemory(bytes);
                }
            } else {
                // Piece by piece into an array of this policy's own, refused at the limit as it
                // grows: BinaryData.toStream() would first collect the whole body into an array of
                // azure-core's that nothing zeroes, with no limit.
                try (var collected = new KeyVaultResponses.BoundedBody(SecretJsonBody.MAX_BODY_LENGTH)) {
                    body.toFluxByteBuffer().doOnNext(collected::add).blockLast();
                    redacted = SecretJsonBody.capture(new ByteArrayInputStream(collected.buffer(), 0, collected.length()), capture.sink, "value");
                }
            }
            capture.captured = true;
            return new CapturedResponse(response, redacted);
        } catch (RuntimeException | Error e) {
            // A refused response leaves nothing behind for a retry, or for a 404 after it.
            capture.discardRefused();
            throw e;
        }
    }

    @Override
    public Mono<HttpResponse> process(HttpPipelineCallContext context, HttpPipelineNextPolicy next) {
        var capture = streamed(context);
        if (capture == null)
            return next.process();

        return Mono.defer(() -> {
            // This policy runs once per attempt: a retry starts from an empty sink.
            capture.startAttempt();
            return next.process();
        }).flatMap(response -> {
            if (response.getStatusCode() != 200) {
                try {
                    KeyVaultResponses.requireVaultsChallenge(response);
                } catch (RuntimeException e) {
                    response.close();
                    throw e;
                }
                var body = new KeyVaultResponses.ErrorBody(ErrorResponseBody.MAX_BODY_LENGTH);
                return response.getBody().takeUntil(chunk -> !body.add(chunk)).then(Mono.fromSupplier(() -> {
                    var error = new CapturedResponse(response, body.forClient(response.getStatusCode()));
                    capture.secretNotFound = error.status == 404 && KeyVaultResponses.isSecretNotFound(error.body);
                    return (HttpResponse) error;
                })).doFinally(signal -> response.close());
            }

            // Collected piece by piece into an array of this policy's own, so a body of any size
            // is refused at the limit the synchronous path has, not aggregated whole first.
            return Mono.using(() -> new KeyVaultResponses.BoundedBody(SecretJsonBody.MAX_BODY_LENGTH),
                    body -> response.getBody().doOnNext(body::add).then(Mono.fromSupplier(() -> {
                        var redacted = SecretJsonBody.capture(new ByteArrayInputStream(body.buffer(), 0, body.length()), capture.sink, "value");
                        capture.captured = true;
                        return (HttpResponse) new CapturedResponse(response, redacted);
                    })).doOnError(e -> capture.discardRefused()),
                    body -> {
                        body.close();
                        response.close();
                    });
        });
    }

    // An error response with its body read up to ErrorResponseBody.MAX_BODY_LENGTH and the rest left
    // unread, for SecretClient's error handling: azure-core's buffer() would keep a body of any
    // length, and SecretClient quotes the whole of it in the exception's message - so one that isn't Key
    // Vault's own error is withheld.
    private static CapturedResponse errorResponse(HttpResponse response) {
        try (response) {
            KeyVaultResponses.requireVaultsChallenge(response);
            var body = new KeyVaultResponses.ErrorBody(ErrorResponseBody.MAX_BODY_LENGTH);
            var data = response.getBodyAsBinaryData();
            if (data != null)
                data.toFluxByteBuffer().takeUntil(chunk -> !body.add(chunk)).blockLast();
            return new CapturedResponse(response, body.forClient(response.getStatusCode()));
        }
    }

    // The request's capture, if it has one, its response then left unbuffered.
    private static Capture streamed(HttpPipelineCallContext context) {
        if (!(context.getData(CAPTURE_KEY).orElse(null) instanceof Capture capture))
            return null;

        context.setData(EAGERLY_READ_RESPONSE, false);
        return capture;
    }

    /** A response as received, with the body SecretClient may see: the secret blanked, or an error body Key Vault's own. */
    private static final class CapturedResponse extends HttpResponse {
        private final int status;
        private final HttpHeaders headers;
        private final byte[] body;

        CapturedResponse(HttpResponse response, byte[] body) {
            super(response.getRequest());
            this.status = response.getStatusCode();
            this.headers = new HttpHeaders(response.getHeaders());
            if (headers.get(HttpHeaderName.CONTENT_LENGTH) != null)
                headers.set(HttpHeaderName.CONTENT_LENGTH, Integer.toString(body.length));
            this.body = body;
        }

        @Override
        public int getStatusCode() {
            return status;
        }

        @Override
        @Deprecated
        public String getHeaderValue(String name) {
            return headers.getValue(HttpHeaderName.fromString(name));
        }

        @Override
        public HttpHeaders getHeaders() {
            return headers;
        }

        @Override
        public Flux<ByteBuffer> getBody() {
            return Flux.defer(() -> Flux.just(ByteBuffer.wrap(body).asReadOnlyBuffer()));
        }

        @Override
        public Mono<byte[]> getBodyAsByteArray() {
            return Mono.fromSupplier(body::clone);
        }

        @Override
        public Mono<String> getBodyAsString() {
            return getBodyAsString(StandardCharsets.UTF_8);
        }

        @Override
        public Mono<String> getBodyAsString(Charset charset) {
            return Mono.fromSupplier(() -> new String(body, charset));
        }

        @Override
        public BinaryData getBodyAsBinaryData() {
            return BinaryData.fromBytes(body);
        }
    }
}
