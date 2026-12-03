package com.x.chatxdk;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class NativeCleanerTest {

    @Test
    void cleanRunsActionAtMostOnce() {
        AtomicInteger runs = new AtomicInteger();
        Object owner = new Object();
        NativeCleaner.Cleanable cleanable = NativeCleaner.register(owner, runs::incrementAndGet);

        cleanable.clean();
        cleanable.clean();

        assertEquals(1, runs.get());
        NativeCleaner.reachabilityFence(owner);
    }

    @Test
    void gcRunsActionForUnclosedOwner() throws InterruptedException {
        CountDownLatch cleaned = new CountDownLatch(1);
        AtomicInteger runs = new AtomicInteger();

        registerUnreferenced(runs, cleaned);

        for (int i = 0; i < 20 && cleaned.getCount() > 0; i++) {
            System.gc();
            if (cleaned.await(100, TimeUnit.MILLISECONDS)) {
                break;
            }
        }

        assertEquals(0, cleaned.getCount(), "cleaner did not run after GC");
        assertEquals(1, runs.get());
    }

    private static void registerUnreferenced(AtomicInteger runs, CountDownLatch cleaned) {
        Object owner = new Object();
        NativeCleaner.register(owner, () -> {
            runs.incrementAndGet();
            cleaned.countDown();
        });
    }
}
