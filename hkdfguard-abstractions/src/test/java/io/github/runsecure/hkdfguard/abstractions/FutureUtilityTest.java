package io.github.runsecure.hkdfguard.abstractions;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import org.junit.jupiter.api.Test;

class FutureUtilityTest {
    @Test
    void cancelling_TheResult_CancelsTheCall() {
        var call = new CompletableFuture<String>();
        var result = FutureUtility.cancelling(new CompletableFuture<Integer>(), call);

        result.cancel(true);

        assertTrue(call.isCancelled());
    }

    @Test
    void completingTheResult_LeavesTheCallAlone() {
        var call = new CompletableFuture<String>();
        var result = FutureUtility.cancelling(new CompletableFuture<Integer>(), call);

        result.complete(1);
        result.cancel(true);

        assertFalse(call.isDone());
    }

    @Test
    void unwrap_RemovesEveryWrapper_AndLeavesAnythingElse() {
        var failure = new IllegalStateException("failure");

        assertSame(failure, FutureUtility.unwrap(new CompletionException(new ExecutionException(failure))));
        assertSame(failure, FutureUtility.unwrap(failure));
        var empty = new CompletionException("no cause", null);
        assertSame(empty, FutureUtility.unwrap(empty));
    }
}
