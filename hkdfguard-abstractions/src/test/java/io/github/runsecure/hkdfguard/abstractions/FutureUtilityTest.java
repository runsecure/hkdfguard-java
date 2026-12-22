package io.github.runsecure.hkdfguard.abstractions;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import org.junit.jupiter.api.Test;

/** {@link KeyWrapperFutures#revealing}: where a revealed key may be, however the unwrap ends. */
class KeyWrapperFuturesTest {
    private static final byte[] KEY = {1, 2, 3, 4, 5, 6, 7, 8};

    // A response holding a key, as an SDK's does: copying from it zeroes it.
    private static final class Response {
        final byte[] plaintext = KEY.clone();
    }

    private static BiFunction<Response, Throwable, Integer> copyInto(byte[] result) {
        return (response, error) -> {
            if (error != null)
                throw new CryptographicException("refused", error);
            System.arraycopy(response.plaintext, 0, result, 0, response.plaintext.length);
            ArrayUtility.zeroMemory(response.plaintext);
            return KEY.length;
        };
    }

    private static byte[] filled() {
        var result = new byte[KEY.length];
        java.util.Arrays.fill(result, (byte) 0xAA);
        return result;
    }

    @Test
    void aResponse_IsRevealedIntoResult() {
        var call = new CompletableFuture<Response>();
        var result = filled();
        var discarded = new ArrayList<Response>();

        var revealed = KeyWrapperFutures.revealing(call, result, copyInto(result), discarded::add);
        assertFalse(revealed.isDone());
        var response = new Response();
        call.complete(response);

        assertEquals(KEY.length, revealed.join());
        assertArrayEquals(KEY, result);
        assertTrue(ArrayUtility.isNullOrEmpty(response.plaintext));
        assertTrue(discarded.isEmpty());
    }

    @Test
    void aFailure_FailsAsAHandleFunctionThrowingItWould_AndZeroesResult() {
        var call = new CompletableFuture<Response>();
        var result = filled();
        var revealed = KeyWrapperFutures.revealing(call, result, copyInto(result), response -> { });

        call.completeExceptionally(new IllegalStateException("unreachable"));

        var e = assertThrows(ExecutionException.class, revealed::get);
        assertEquals("refused", assertInstanceOfCryptographic(e.getCause()).getMessage());
        assertThrows(CompletionException.class, revealed::join);
        assertFalse(revealed.isCancelled());
        assertTrue(ArrayUtility.isNullOrEmpty(result));
    }

    private static CryptographicException assertInstanceOfCryptographic(Throwable error) {
        assertTrue(error instanceof CryptographicException, String.valueOf(error));
        return (CryptographicException) error;
    }

    @Test
    void aRevealThatFailsAfterItCopied_LeavesNothingInResult() {
        var call = new CompletableFuture<Response>();
        var result = filled();
        var revealed = KeyWrapperFutures.revealing(call, result, (response, error) -> {
            System.arraycopy(response.plaintext, 0, result, 0, KEY.length);
            throw new IllegalArgumentException("too small");
        }, response -> { });

        call.complete(new Response());

        assertTrue(revealed.isCompletedExceptionally());
        assertTrue(ArrayUtility.isNullOrEmpty(result));
    }

    @Test
    void cancelling_CancelsTheCall_ZeroesResult_AndNothingIsCopiedAfterwards() {
        var call = new CompletableFuture<Response>();
        var result = filled();
        var reveals = new AtomicInteger();
        var revealed = KeyWrapperFutures.revealing(call, result, (response, error) -> {
            reveals.incrementAndGet();
            return copyInto(result).apply(response, error);
        }, response -> { });

        assertTrue(revealed.cancel(true));

        assertTrue(call.isCancelled());
        assertThrows(CancellationException.class, revealed::join);
        assertTrue(ArrayUtility.isNullOrEmpty(result));
        assertEquals(0, reveals.get());
    }

    @Test
    void aResponseNobodyWaitsFor_IsDiscarded_NotRevealed() {
        var call = new CompletableFuture<Response>();
        var result = filled();
        var discarded = new ArrayList<Response>();
        var revealed = KeyWrapperFutures.revealing(call, result, copyInto(result), response -> {
            discarded.add(response);
            ArrayUtility.zeroMemory(response.plaintext);
        });

        // Not a cancellation, so the call isn't cancelled and its response still arrives.
        var abandoned = new IllegalStateException("abandoned");
        assertTrue(revealed.completeExceptionally(abandoned));
        assertFalse(call.isDone());
        assertTrue(ArrayUtility.isNullOrEmpty(result));
        var response = new Response();
        call.complete(response);

        assertSame(response, discarded.get(0));
        assertTrue(ArrayUtility.isNullOrEmpty(response.plaintext));
        assertTrue(ArrayUtility.isNullOrEmpty(result));
        assertSame(abandoned, assertThrows(ExecutionException.class, revealed::get).getCause());
    }

    @Test
    void aFailedCallNobodyWaitsFor_DiscardsNothing() {
        var call = new CompletableFuture<Response>();
        var discarded = new ArrayList<Response>();
        var revealed = KeyWrapperFutures.revealing(call, filled(), copyInto(filled()), discarded::add);

        revealed.completeExceptionally(new IllegalStateException("abandoned"));
        call.completeExceptionally(new IllegalStateException("late"));

        assertTrue(discarded.isEmpty());
    }

    @Test
    void aCancellationDuringTheCopy_WaitsForIt_ThenZeroesResult() throws Exception {
        var call = new CompletableFuture<Response>();
        var result = filled();
        var copying = new CountDownLatch(1);
        var finish = new CountDownLatch(1);
        var revealed = KeyWrapperFutures.revealing(call, result, (response, error) -> {
            System.arraycopy(response.plaintext, 0, result, 0, 4); // half-way
            copying.countDown();
            try {
                assertTrue(finish.await(10, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
            System.arraycopy(response.plaintext, 4, result, 4, 4);
            ArrayUtility.zeroMemory(response.plaintext);
            return KEY.length;
        }, response -> { });

        var answering = Thread.ofPlatform().start(() -> call.complete(new Response()));
        assertTrue(copying.await(10, TimeUnit.SECONDS));
        // Returns only once result is zeroed, which waits for the copy to finish.
        var cancelling = Thread.ofPlatform().start(() -> revealed.cancel(true));
        cancelling.join(200);
        assertTrue(cancelling.isAlive(), "the cancellation didn't wait for the copy under way");

        finish.countDown();
        cancelling.join(10_000);
        answering.join(10_000);

        assertTrue(revealed.isCancelled());
        assertTrue(ArrayUtility.isNullOrEmpty(result), "the key was left in result after a cancellation");
    }

    @Test
    void aCallAlreadyComplete_IsRevealedAtOnce() {
        var result = filled();

        var revealed = KeyWrapperFutures.revealing(CompletableFuture.completedFuture(new Response()), result, copyInto(result), response -> { });

        assertEquals(KEY.length, revealed.getNow(null));
        assertArrayEquals(KEY, result);
    }

    @Test
    void theArguments_AreChecked() {
        var call = new CompletableFuture<Response>();
        var result = filled();
        assertThrows(NullPointerException.class, () -> KeyWrapperFutures.revealing(null, result, copyInto(result), response -> { }));
        assertThrows(NullPointerException.class, () -> KeyWrapperFutures.revealing(call, null, copyInto(result), response -> { }));
        assertThrows(NullPointerException.class, () -> KeyWrapperFutures.revealing(call, result, null, response -> { }));
        assertThrows(NullPointerException.class, () -> KeyWrapperFutures.revealing(call, result, copyInto(result), null));
        assertNull(call.getNow(null));
    }
}
