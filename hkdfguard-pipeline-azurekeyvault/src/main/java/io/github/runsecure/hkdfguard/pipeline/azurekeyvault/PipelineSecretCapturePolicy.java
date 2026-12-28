package io.github.runsecure.hkdfguard.pipeline.azurekeyvault;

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
import io.github.runsecure.hkdfguard.pipeline.ResponseBody;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Takes the secret out of a Get Secret response before SecretClient can turn it into a String, as
 * hkdfguard-cache-azurekeyvault's capture policy does. Acts only on a request whose Context holds a
 * {@link Capture} (see {@link #context}); every other request passes through untouched, so a client
 * built from the same builder reads secrets as usual.
 * <p>
 * For a capturing request it turns azure-core's eager reading of the response off, so the HTTP
 * client hands over the body as a stream rather than reading it into an array of its own first. A
 * 200's body is then collected piece by piece into an array of the policy's own, under
 * {@link ResponseBody#MAX_LENGTH} - never into one of azure-core's - handed to the capture and zeroed,
 * and SecretClient is given an empty object in its place - nothing the writer needs is in the
 * response, as with the .NET pipeline writer. An HTTP client that buffers the body regardless hands
 * it over as an array this policy can reach, and that array is zeroed once the capture has it. Any
 * other status's body is read up to {@link ErrorResponseBody#MAX_BODY_LENGTH} bytes, the rest left
 * unread, and handed to SecretClient for its error handling - which quotes it whole in the
 * exception's message, so azure-core's own buffering, which has no limit, isn't used. A 401
 * whose challenge asks for a token to anything but the vault's own service is refused first (see
 * {@link KeyVaultResponses#requireVaultsChallenge}). A 404 is also looked at, to tell the read whether it is Key Vault's own (see
 * {@link KeyVaultResponses#isSecretNotFound}). The asynchronous pipeline, which the writer's own
 * client never takes, collects the body under the same size limit.
 */
final class PipelineSecretCapturePolicy implements HttpPipelinePolicy {
    /** The Context key a read's {@link Capture} travels under. */
    static final String CAPTURE_KEY = "io.github.runsecure.hkdfguard.pipeline.azurekeyvault.capture";

    // azure-core's own key (HttpUtils.AZURE_EAGERLY_READ_RESPONSE, which isn't exported): a REST
    // method that sets it true has the HTTP client read the whole body into an array.
    static final String EAGERLY_READ_RESPONSE = "azure-eagerly-read-response";

    static final PipelineSecretCapturePolicy INSTANCE = new PipelineSecretCapturePolicy();

    private static final byte[] EMPTY_OBJECT = "{}".getBytes(StandardCharsets.US_ASCII);

    private PipelineSecretCapturePolicy() {
    }

    /** Takes a successful Get Secret response body, body[0, length), in an array zeroed once it returns. */
    @FunctionalInterface
    interface BodyCapture {
        void capture(byte[] body, int length);
    }

    /** One read's capture, and whether its response reached it. */
    static final class Capture {
        private final BodyCapture body;
        private volatile boolean captured;
        private volatile boolean secretNotFound;

        Capture(BodyCapture body) {
            this.body = Objects.requireNonNull(body, "body");
        }

        /** Whether a 200 response passed through this policy, so its body went to the capture. */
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

        private void take(byte[] response, int length) {
            body.capture(response, length);
            captured = true;
        }
    }

    /** The Context of a request whose response body goes to {@code capture}. */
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
        var response = next.processSync();
        if (capture == null)
            return response;
        if (response.getStatusCode() != 200) {
            var error = errorResponse(response);
            capture.secretNotFound = error.status == 404 && KeyVaultResponses.isSecretNotFound(error.body);
            return error;
        }

        capture.secretNotFound = false;
        try (response) {
            var body = response.getBodyAsBinaryData();
            if (body.isReplayable()) {
                // Already in memory: azure-core's own array, for a body the HTTP client buffered.
                var bytes = body.toBytes();
                try {
                    capture.take(bytes, bytes.length);
                } finally {
                    ArrayUtility.zeroMemory(bytes);
                }
            } else {
                // Piece by piece into an array of this policy's own, refused at the limit as it
                // grows: BinaryData.toStream() would first collect the whole body into an array of
                // azure-core's that nothing zeroes, with no limit.
                try (var collected = new KeyVaultResponses.BoundedBody(ResponseBody.MAX_LENGTH)) {
                    body.toFluxByteBuffer().doOnNext(collected::add).blockLast();
                    capture.take(collected.buffer(), collected.length());
                }
            }
            return new CapturedResponse(response);
        }
    }

    @Override
    public Mono<HttpResponse> process(HttpPipelineCallContext context, HttpPipelineNextPolicy next) {
        var capture = streamed(context);
        if (capture == null)
            return next.process();

        return next.process().flatMap(response -> {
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

            capture.secretNotFound = false;

            // Collected piece by piece into an array of this policy's own, so a body of any size
            // is refused at the limit the synchronous path has, not aggregated whole first.
            return Mono.using(() -> new KeyVaultResponses.BoundedBody(ResponseBody.MAX_LENGTH),
                    body -> response.getBody().doOnNext(body::add).then(Mono.fromSupplier(() -> {
                        capture.take(body.buffer(), body.length());
                        return (HttpResponse) new CapturedResponse(response);
                    })),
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

    /** A response as received, with the body SecretClient may see: an empty object, or an error body Key Vault's own. */
    private static final class CapturedResponse extends HttpResponse {
        private final int status;
        private final HttpHeaders headers;
        private final byte[] body;

        CapturedResponse(HttpResponse response) {
            this(response, EMPTY_OBJECT);
        }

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
            return BinaryData.fromBytes(body.clone());
        }
    }
}
