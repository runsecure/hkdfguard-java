package io.github.runsecure.hkdfguard.abstractions;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.Objects;

/**
 * Future plumbing shared by the network KMS key wrappers (AWS KMS, Azure Key Vault, Google Cloud
 * KMS), whose every call completes on the client's threads, and by the caches that fetch from a
 * remote secret store.
 */
public final class KeyWrapperFutures {
    private KeyWrapperFutures() {
    }

    /**
     * Ties {@code result}, the future a caller holds, to {@code call}, the client's request it is
     * waiting on: cancelling the first cancels the second.
     *
     * @return result
     */
    public static <T> CompletableFuture<T> cancelling(CompletableFuture<T> result, CompletableFuture<?> call) {
        result.whenComplete((value, error) -> {
            if (result.isCancelled())
                call.cancel(true);
        });
        return result;
    }

    /**
     * The future an unwrap returns for {@code call}, the client's request that answers with the
     * revealed key: {@code reveal} copies the key from the response into {@code result} and gives
     * its length, or throws the failure to report. Cancelling the returned future cancels call, and
     * however the returned future fails - a refusal, a cancellation, a caller completing it itself -
     * result is zeroed, after a copy already under way and never before one: no copy starts once the
     * future is done. A response that arrives when nobody waits for it any more is given to
     * {@code discard}, to zero the key it holds.
     * <p>
     * A plain {@code call.handle(...)} does neither: its function never runs once the future it
     * returned is cancelled, so the response is dropped as it is, and a cancellation during the copy
     * leaves the key in result.
     *
     * @param reveal  given the response and failure as {@link CompletableFuture#handle} gives them;
     *                zeroes what it copied from, whether or not it throws
     * @param discard given a response reveal was never given; never null itself
     * @return completes with what reveal returned, or exceptionally as a handle function throwing
     *         the same would
     */
    public static <T> CompletableFuture<Integer> revealing(CompletableFuture<T> call, byte[] result,
            BiFunction<? super T, Throwable, Integer> reveal, Consumer<? super T> discard) {
        Objects.requireNonNull(call, "call");
        Objects.requireNonNull(result, "result");
        Objects.requireNonNull(reveal, "reveal");
        Objects.requireNonNull(discard, "discard");
        var revealed = new CompletableFuture<Integer>();
        var lock = new Object();

        // On call itself, not on a future the caller can cancel: it runs whatever became of revealed.
        call.whenComplete((response, error) -> {
            Integer length = null;
            Throwable failure = null;
            synchronized (lock) {
                if (revealed.isDone()) {
                    if (response != null)
                        discard.accept(response);
                    return;
                }
                try {
                    length = reveal.apply(response, error);
                } catch (Throwable e) {
                    ArrayUtility.zeroMemory(result);
                    failure = e instanceof CompletionException ? e : new CompletionException(e);
                }
            }

            // Completed outside the lock, so nothing waiting on the future runs under it. If the
            // future was completed meanwhile, the action below zeroes result - or already has.
            if (failure != null)
                revealed.completeExceptionally(failure);
            else
                revealed.complete(length);
        });

        // Waits for a copy under way, then zeroes what it wrote. When this ran before the copy was
        // reached, the copy never starts.
        revealed.whenComplete((length, error) -> {
            if (error != null) {
                synchronized (lock) {
                    ArrayUtility.zeroMemory(result);
                }
            }
        });
        return cancelling(revealed, call);
    }

    /**
     * The failure itself, under any {@link CompletionException} or {@link ExecutionException} a
     * future wrapped it in.
     */
    public static Throwable unwrap(Throwable error) {
        while ((error instanceof CompletionException || error instanceof ExecutionException) && error.getCause() != null)
            error = error.getCause();
        return error;
    }
}
