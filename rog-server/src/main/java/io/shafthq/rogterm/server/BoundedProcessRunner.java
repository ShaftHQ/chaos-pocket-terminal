package io.shafthq.rogterm.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Fixed-argv subprocess helper that drains child stdout/stderr concurrently into a bounded buffer
 * <em>before</em> awaiting {@link Process#waitFor(long, TimeUnit)} (RETRO-CARBON-11), preventing
 * 64 KiB OS pipe-buffer deadlocks and enforcing deterministic timeout destruction.
 */
public final class BoundedProcessRunner {

    public static final int DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;

    private BoundedProcessRunner() {
    }

    public record ProcessResult(int exitCode, String stdout, boolean timedOut, boolean truncated) {
        public ProcessResult {
            stdout = (stdout == null) ? "" : stdout;
        }

        public boolean isSuccess() {
            return !timedOut && exitCode == 0;
        }
    }

    public static Optional<ProcessResult> run(List<String> argv, long timeoutMillis) {
        return run(argv, null, null, timeoutMillis, DEFAULT_MAX_OUTPUT_BYTES);
    }

    public static Optional<ProcessResult> run(List<String> argv, long timeoutMillis, int maxOutputBytes) {
        return run(argv, null, null, timeoutMillis, maxOutputBytes);
    }

    public static Optional<ProcessResult> run(
            List<String> argv,
            Path workingDir,
            Map<String, String> extraEnv,
            long timeoutMillis,
            int maxOutputBytes) {
        Objects.requireNonNull(argv, "argv must not be null");
        if (argv.isEmpty()) {
            throw new IllegalArgumentException("argv must not be empty");
        }
        for (String arg : argv) {
            if (arg == null) {
                throw new IllegalArgumentException("argv elements must not be null");
            }
        }
        long effectiveTimeoutMs = Math.max(1L, timeoutMillis);
        int effectiveCap = Math.max(256, maxOutputBytes);

        ProcessBuilder pb = new ProcessBuilder(argv);
        if (workingDir != null) {
            pb.directory(workingDir.toFile());
        }
        if (extraEnv != null && !extraEnv.isEmpty()) {
            pb.environment().putAll(extraEnv);
        }
        pb.redirectErrorStream(true);

        final Process proc;
        try {
            proc = pb.start();
        } catch (IOException e) {
            return Optional.empty();
        }

        try {
            proc.getOutputStream().close();
        } catch (IOException ignored) {
        }

        ByteArrayOutputStream captured = new ByteArrayOutputStream(Math.min(4096, effectiveCap));
        AtomicBoolean truncated = new AtomicBoolean(false);
        InputStream procStdout = proc.getInputStream();

        Thread drainThread = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream in = procStdout) {
                int n;
                while ((n = in.read(buf)) != -1) {
                    if (n == 0) {
                        continue;
                    }
                    synchronized (captured) {
                        int remaining = effectiveCap - captured.size();
                        if (remaining > 0) {
                            int toCopy = Math.min(n, remaining);
                            captured.write(buf, 0, toCopy);
                            if (toCopy < n) {
                                truncated.set(true);
                            }
                        } else {
                            truncated.set(true);
                        }
                    }
                }
            } catch (IOException ignored) {
                // Pipe closed on process exit or timeout destruction.
            }
        }, "rogterm-proc-drain");
        drainThread.setDaemon(true);
        drainThread.start();

        boolean finished;
        try {
            finished = proc.waitFor(effectiveTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            proc.destroyForcibly();
            closeQuietly(procStdout);
            Thread.currentThread().interrupt();
            return Optional.empty();
        }

        if (!finished) {
            proc.destroyForcibly();
            closeQuietly(procStdout);
            joinQuietly(drainThread, 150L);
            String partial;
            synchronized (captured) {
                partial = captured.toString(StandardCharsets.UTF_8);
            }
            return Optional.of(new ProcessResult(-1, partial, true, truncated.get()));
        }

        joinQuietly(drainThread, Math.min(500L, Math.max(50L, effectiveTimeoutMs)));
        String fullText;
        synchronized (captured) {
            fullText = captured.toString(StandardCharsets.UTF_8);
        }
        return Optional.of(new ProcessResult(proc.exitValue(), fullText, false, truncated.get()));
    }

    public static Optional<String> runForSuccessStdout(List<String> argv, long timeoutMillis) {
        return runForSuccessStdout(argv, timeoutMillis, DEFAULT_MAX_OUTPUT_BYTES);
    }

    public static Optional<String> runForSuccessStdout(
            List<String> argv, long timeoutMillis, int maxOutputBytes) {
        Optional<ProcessResult> res = run(argv, timeoutMillis, maxOutputBytes);
        if (res.isPresent() && res.get().isSuccess()) {
            return Optional.of(res.get().stdout());
        }
        return Optional.empty();
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void joinQuietly(Thread t, long waitMs) {
        try {
            t.join(waitMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
