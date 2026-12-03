package com.x.chatxdk;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.PhantomReference;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * GC backstop for native handles ({@link Chat}, {@link FileEncryptor}, {@link FileDecryptor})
 * and a reachability fence that works on Java 8 as well as Java 9+.
 *
 * <p>Each registered action runs at most once, whether triggered by explicit {@code close()} or by
 * garbage collection of an unclosed owner.
 */
final class NativeCleaner {

    interface Cleanable {
        void clean();
    }

    private static final ReferenceQueue<Object> QUEUE = new ReferenceQueue<>();
    private static final Set<CleanableRef> REFS = ConcurrentHashMap.newKeySet();
    private static final MethodHandle REACHABILITY_FENCE = findReachabilityFence();
    private static volatile Object fenceSink;

    static {
        Thread thread = new Thread(NativeCleaner::drainQueue, "chatxdk-cleaner");
        thread.setDaemon(true);
        thread.start();
    }

    private NativeCleaner() {}

    static Cleanable register(Object owner, Runnable action) {
        CleanableRef ref = new CleanableRef(owner, action);
        REFS.add(ref);
        return ref;
    }

    static void reachabilityFence(Object ref) {
        if (REACHABILITY_FENCE != null) {
            try {
                REACHABILITY_FENCE.invokeExact(ref);
                return;
            } catch (Throwable ignored) {
                // Reference.reachabilityFence does not throw.
            }
        }
        fenceSink = ref;
        fenceSink = null;
    }

    private static MethodHandle findReachabilityFence() {
        try {
            return MethodHandles.publicLookup()
                    .findStatic(Reference.class, "reachabilityFence", MethodType.methodType(void.class, Object.class));
        } catch (NoSuchMethodException | IllegalAccessException e) {
            return null;
        }
    }

    private static void drainQueue() {
        while (true) {
            try {
                Reference<?> ref = QUEUE.remove();
                if (ref instanceof CleanableRef) {
                    ((CleanableRef) ref).clean();
                }
            } catch (InterruptedException ignored) {
                // Keep draining; daemon thread exits with the JVM.
            } catch (Throwable ignored) {
                // Never let a cleanup failure kill the cleaner thread.
            }
        }
    }

    private static final class CleanableRef extends PhantomReference<Object> implements Cleanable {
        private final Runnable action;
        private final AtomicBoolean cleaned = new AtomicBoolean(false);

        CleanableRef(Object owner, Runnable action) {
            super(owner, QUEUE);
            this.action = action;
        }

        @Override
        public void clean() {
            if (cleaned.compareAndSet(false, true)) {
                REFS.remove(this);
                clear();
                action.run();
            }
        }
    }
}
