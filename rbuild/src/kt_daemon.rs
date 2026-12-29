use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cas::sha256_bytes;
use crate::config::{absolutize_path, Toolchain};
use crate::versions::{daemon_idle_secs, jvm_gc_args, jvm_heap_arg_for, JvmHeapProfile};

const KT_DAEMON_JAVA: &str = r#"
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.jetbrains.kotlin.cli.common.ExitCode;
import org.jetbrains.kotlin.cli.jvm.K2JVMCompiler;

public class RbuildKtDaemon {
    private static final Object COMPILE_LOCK = new Object();
    // Resolved once per daemon JVM instead of on every IC_COMPILE request.
    private static final Method IC_COMPILE_METHOD = resolveIcCompileMethod();

    private static Method resolveIcCompileMethod() {
        try {
            Class<?> runnerClass = Class.forName("RbuildKtIncrementalRunner");
            return runnerClass.getMethod("compile",
                File.class, File.class, File.class, File.class,
                boolean.class, List.class, List.class, List.class, String[].class,
                PrintStream.class);
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean tokenEquals(String expected, String actual) {
        if (expected == null || actual == null) return false;
        return java.security.MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.UTF_8),
            actual.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: RbuildKtDaemon <stateFile> <fingerprint> <idleSecs>");
            System.exit(2);
        }
        System.setProperty("kotlin.environment.keepalive", "true");
        Path stateFile = Paths.get(args[0]);
        String fingerprint = args[1];
        long idleMillis = Long.parseLong(args[2]) * 1000L;
        // Auth token arrives on stdin so it never appears in argv / /proc/<pid>/cmdline.
        String tokenLine = new BufferedReader(
            new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        if (tokenLine == null || tokenLine.trim().isEmpty()) {
            System.err.println("RbuildKtDaemon: missing auth token on stdin");
            System.exit(2);
        }
        final String token = tokenLine.trim();

        ServerSocket server = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
        server.setSoTimeout(2000);
        int port = server.getLocalPort();
        long pid = ProcessHandle.current().pid();

        if (stateFile.getParent() != null) {
            Files.createDirectories(stateFile.getParent());
        }
        String state = port + "\n" + pid + "\n" + token + "\n" + fingerprint + "\nproto=6\n";
        Path stateTmp = stateFile.resolveSibling(stateFile.getFileName().toString() + ".tmp." + pid);
        Files.deleteIfExists(stateTmp);
        try {
            Files.createFile(stateTmp, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            Files.createFile(stateTmp);
        }
        try {
            Files.setPosixFilePermissions(
                stateTmp,
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")
            );
        } catch (Throwable ignored) {}
        Files.writeString(stateTmp, state, StandardCharsets.UTF_8,
            java.nio.file.StandardOpenOption.TRUNCATE_EXISTING,
            java.nio.file.StandardOpenOption.WRITE);
        try {
            Files.move(stateTmp, stateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (Throwable e) {
            try {
                Files.move(stateTmp, stateFile, StandardCopyOption.REPLACE_EXISTING);
            } catch (Throwable e2) {
                Files.deleteIfExists(stateTmp);
                throw e2;
            }
        }

        AtomicBoolean running = new AtomicBoolean(true);
        AtomicLong lastActive = new AtomicLong(System.currentTimeMillis());
        AtomicInteger active = new AtomicInteger(0);

        K2JVMCompiler compiler = new K2JVMCompiler();

        // Reusable bounded pool instead of a new Thread per connection.
        // SynchronousQueue + max 32 keeps PING responsive while a compile
        // runs (core threads stay alive across builds).
        ThreadPoolExecutor connPool = new ThreadPoolExecutor(
            2, 32, 60L, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
        try {
            while (running.get()) {
                if (active.get() == 0 && System.currentTimeMillis() - lastActive.get() > idleMillis) {
                    break;
                }
                Socket sock;
                try {
                    sock = server.accept();
                } catch (SocketTimeoutException e) {
                    continue;
                }
                lastActive.set(System.currentTimeMillis());
                final Socket client = sock;
                active.incrementAndGet();
                Runnable worker = () -> {
                    try (Socket s = client) {
                        s.setSoTimeout(300_000);
                        BufferedReader br = new BufferedReader(
                            new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                        OutputStream out = s.getOutputStream();

                        String reqToken = br.readLine();
                        if (!tokenEquals(token, reqToken)) {
                            out.write("ERR\nunauthorized\n".getBytes(StandardCharsets.UTF_8));
                            out.flush();
                            return;
                        }
                        String cmd = br.readLine();
                        if ("PING".equals(cmd)) {
                            out.write(("OK\n" + pid + "\n").getBytes(StandardCharsets.UTF_8));
                            out.flush();
                        } else if ("STOP".equals(cmd)) {
                            out.write("OK\n".getBytes(StandardCharsets.UTF_8));
                            out.flush();
                            running.set(false);
                        } else if ("COMPILE".equals(cmd)) {
                            int count = Integer.parseInt(br.readLine().trim());
                            String[] cargs = new String[count];
                            for (int i = 0; i < count; i++) {
                                cargs[i] = br.readLine();
                            }
                            ByteArrayOutputStream buf = new ByteArrayOutputStream();
                            int exitCode;
                            synchronized (COMPILE_LOCK) {
                                PrintStream ps = new PrintStream(buf, true, StandardCharsets.UTF_8);
                                ExitCode ec = compiler.exec(ps, cargs);
                                ps.flush();
                                exitCode = ec.getCode();
                            }
                            byte[] payload = buf.toByteArray();
                            String header = "RESULT\n" + exitCode + "\n" + payload.length + "\n";
                            out.write(header.getBytes(StandardCharsets.UTF_8));
                            out.write(payload);
                            out.flush();
                        } else if ("IC_COMPILE".equals(cmd)) {
                            File icDir = Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile();
                            File outDir = Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile();
                            File shrunkDir = Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile();
                            File projDir = Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile();
                            boolean isIncremental = "1".equals(br.readLine().trim());
                            int modCount = Integer.parseInt(br.readLine().trim());
                            List<File> modFiles = new ArrayList<>(modCount);
                            for (int i = 0; i < modCount; i++) {
                                modFiles.add(Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile());
                            }
                            int remCount = Integer.parseInt(br.readLine().trim());
                            List<File> remFiles = new ArrayList<>(remCount);
                            for (int i = 0; i < remCount; i++) {
                                remFiles.add(Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile());
                            }
                            int srcCount = Integer.parseInt(br.readLine().trim());
                            List<File> srcs = new ArrayList<>(srcCount);
                            for (int i = 0; i < srcCount; i++) {
                                srcs.add(Paths.get(br.readLine().trim()).toAbsolutePath().normalize().toFile());
                            }
                            int flagCount = Integer.parseInt(br.readLine().trim());
                            String[] cflags = new String[flagCount];
                            for (int i = 0; i < flagCount; i++) {
                                cflags[i] = br.readLine();
                            }

                            ByteArrayOutputStream buf = new ByteArrayOutputStream();
                            int exitCode = 0;
                            String fallbackErr = null;
                            synchronized (COMPILE_LOCK) {
                                try {
                                    PrintStream ps = new PrintStream(buf, true, StandardCharsets.UTF_8);
                                    Method m = IC_COMPILE_METHOD;
                                    if (m == null) {
                                        throw new ClassNotFoundException("RbuildKtIncrementalRunner");
                                    }
                                    exitCode = (Integer) m.invoke(null,
                                        icDir, outDir, shrunkDir, projDir,
                                        isIncremental, modFiles, remFiles, srcs, cflags, ps);
                                    ps.flush();
                                } catch (Throwable t) {
                                    Throwable cause = t;
                                    while (cause.getCause() != null) {
                                        cause = cause.getCause();
                                    }
                                    StringWriter sw = new StringWriter();
                                    cause.printStackTrace(new PrintWriter(sw));
                                    String detail = sw.toString();
                                    if (cause instanceof ClassNotFoundException
                                            && detail.contains("RbuildKtIncrementalRunner")) {
                                        try {
                                            Path errFile = stateFile.getParent().resolve("ic-runner-error.txt");
                                            if (Files.isRegularFile(errFile)) {
                                                String compErr = Files.readString(errFile, StandardCharsets.UTF_8).trim();
                                                if (!compErr.isEmpty()) {
                                                    detail = "IC runner compile failed: " + compErr;
                                                }
                                            }
                                        } catch (Throwable ignored) {}
                                    }
                                    fallbackErr = detail;
                                }
                            }
                            if (fallbackErr != null) {
                                byte[] payload = fallbackErr.getBytes(StandardCharsets.UTF_8);
                                String header = "IC_FALLBACK\n" + payload.length + "\n";
                                out.write(header.getBytes(StandardCharsets.UTF_8));
                                out.write(payload);
                            } else {
                                byte[] payload = buf.toByteArray();
                                String header = "RESULT\n" + exitCode + "\n" + payload.length + "\n";
                                out.write(header.getBytes(StandardCharsets.UTF_8));
                                out.write(payload);
                            }
                            out.flush();
                        } else {
                            out.write("ERR\nunknown command\n".getBytes(StandardCharsets.UTF_8));
                            out.flush();
                        }
                    } catch (Throwable t) {
                        System.err.println("daemon request error: " + t);
                    } finally {
                        active.decrementAndGet();
                        lastActive.set(System.currentTimeMillis());
                    }
                };
                try {
                    connPool.execute(worker);
                } catch (RejectedExecutionException ree) {
                    active.decrementAndGet();
                    try { client.close(); } catch (Throwable ignored) {}
                }
            }
        } finally {
            connPool.shutdownNow();
            server.close();
            try {
                Files.deleteIfExists(stateFile);
            } catch (Throwable ignored) {}
        }
    }
}
"#;

const KT_INCREMENTAL_JAVA: &str = r#"
import java.io.File;
import java.io.PrintStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import com.intellij.openapi.Disposable;
import com.intellij.openapi.util.Disposer;
import kotlin.jvm.functions.Function0;
import org.jetbrains.kotlin.build.report.BuildReporter;
import org.jetbrains.kotlin.build.report.ICReporter;
import org.jetbrains.kotlin.build.report.metrics.BuildAttribute;
import org.jetbrains.kotlin.build.report.metrics.BuildMetrics;
import org.jetbrains.kotlin.build.report.metrics.BuildMetricsReporter;
import org.jetbrains.kotlin.build.report.metrics.BuildMetricsReporterImpl;
import org.jetbrains.kotlin.build.report.metrics.BuildPerformanceMetric;
import org.jetbrains.kotlin.build.report.metrics.BuildTimeMetric;
import org.jetbrains.kotlin.build.report.metrics.GcMetric;
import org.jetbrains.kotlin.cli.common.ExitCode;
import org.jetbrains.kotlin.cli.common.arguments.K2JVMCompilerArguments;
import org.jetbrains.kotlin.cli.common.messages.CompilerMessageSeverity;
import org.jetbrains.kotlin.cli.common.messages.CompilerMessageSourceLocation;
import org.jetbrains.kotlin.cli.common.messages.MessageCollector;
import org.jetbrains.kotlin.cli.common.messages.MessageRenderer;
import org.jetbrains.kotlin.cli.common.messages.PrintingMessageCollector;
import org.jetbrains.kotlin.cli.jvm.K2JVMCompiler;
import org.jetbrains.kotlin.cli.jvm.compiler.KotlinCoreApplicationEnvironment;
import org.jetbrains.kotlin.cli.jvm.compiler.KotlinCoreEnvironment;
import org.jetbrains.kotlin.cli.jvm.plugins.PluginsLoader;
import org.jetbrains.kotlin.compiler.plugin.CommandLineProcessor;
import org.jetbrains.kotlin.compiler.plugin.CompilerPluginRegistrar;
import org.jetbrains.kotlin.config.CompilerConfiguration;
import org.jetbrains.kotlin.incremental.ChangedFiles;
import org.jetbrains.kotlin.incremental.ClasspathChanges;
import org.jetbrains.kotlin.incremental.ClasspathSnapshotFiles;
import org.jetbrains.kotlin.incremental.IncrementalCompilationFeatures;
import org.jetbrains.kotlin.incremental.IncrementalJvmCompilerRunner;
import org.jetbrains.kotlin.incremental.components.LookupTracker;
import org.jetbrains.kotlin.incremental.storage.FileLocations;
import org.jetbrains.kotlin.util.ServiceLoaderLite;

public class RbuildKtIncrementalRunner {
    private static final ConcurrentHashMap<String, URLClassLoader> PLUGIN_LOADER_CACHE =
            new ConcurrentHashMap<>();
    private static final Object ENV_LOCK = new Object();
    private static KotlinCoreApplicationEnvironment keptAppEnv = null;
    private static String lastJarClasspathSig = null;

    private static URLClassLoader cachedPluginClassLoader(Collection<String> pluginClasspath) {
        List<String> keys = new ArrayList<>(pluginClasspath.size());
        List<File> files = new ArrayList<>(pluginClasspath.size());
        for (String p : pluginClasspath) {
            File f = new File(p);
            String path = p;
            try {
                path = f.getCanonicalPath();
            } catch (Throwable ignored) {}
            keys.add(path + ":" + f.length() + ":" + f.lastModified());
            files.add(f);
        }
        String cacheKey = String.join("|", keys);
        return PLUGIN_LOADER_CACHE.computeIfAbsent(cacheKey, k -> {
            List<URL> urls = new ArrayList<>(files.size());
            for (File f : files) {
                try {
                    urls.add(f.toURI().toURL());
                } catch (Throwable ignored) {}
            }
            return new URLClassLoader(
                urls.toArray(new URL[0]),
                CompilerPluginRegistrar.class.getClassLoader()
            );
        });
    }

    private static final PluginsLoader CACHED_PLUGINS_LOADER = new PluginsLoader() {
        @Override
        public List<CompilerPluginRegistrar> loadCompilerPluginRegistrars(
                Collection<String> pluginClasspath,
                Disposable parentDisposable) {
            URLClassLoader cl = cachedPluginClassLoader(pluginClasspath);
            return ServiceLoaderLite.INSTANCE.loadImplementations(
                CompilerPluginRegistrar.class, cl);
        }

        @Override
        public List<CommandLineProcessor> loadCommandLineProcessors(
                Collection<String> pluginClasspath,
                Disposable parentDisposable) {
            URLClassLoader cl = cachedPluginClassLoader(pluginClasspath);
            return ServiceLoaderLite.INSTANCE.loadImplementations(
                CommandLineProcessor.class, cl);
        }
    };

    private static void ensureFastJarCacheState(String[] cflags) {
        if ("0".equals(System.getenv("RBUILD_KEEP_JAR_FS"))) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cflags.length - 1; i++) {
            if ("-classpath".equals(cflags[i]) || "-cp".equals(cflags[i])) {
                String[] entries = cflags[i + 1].split(File.pathSeparator);
                for (String entry : entries) {
                    if (entry.endsWith(".jar")) {
                        File f = new File(entry);
                        sb.append(entry).append(':')
                          .append(f.length()).append(':')
                          .append(f.lastModified()).append('|');
                    }
                }
            }
        }
        String sig = sb.toString();
        synchronized (ENV_LOCK) {
            if (keptAppEnv == null) {
                try {
                    org.jetbrains.kotlin.cli.jvm.compiler.CompatKt.setupIdeaStandaloneExecution();
                } catch (Throwable ignored) {}
                Disposable keeper = Disposer.newDisposable("rbuild-app-env-keepalive");
                keptAppEnv = KotlinCoreEnvironment.Companion.getOrCreateApplicationEnvironment(
                    keeper, new CompilerConfiguration());
            } else if (lastJarClasspathSig != null && !lastJarClasspathSig.equals(sig)) {
                keptAppEnv.idleCleanup();
            }
            lastJarClasspathSig = sig;
        }
    }
    private static final class FilteredMessageCollector implements MessageCollector {
        private final MessageCollector delegate;
        private boolean errors = false;

        FilteredMessageCollector(MessageCollector delegate) {
            this.delegate = delegate;
        }

        @Override
        public void clear() {
            delegate.clear();
            errors = false;
        }

        @Override
        public boolean hasErrors() {
            return errors || delegate.hasErrors();
        }

        @Override
        public void report(
                CompilerMessageSeverity severity,
                String message,
                CompilerMessageSourceLocation location) {
            if (severity == CompilerMessageSeverity.OUTPUT
                    || severity == CompilerMessageSeverity.LOGGING
                    || severity == CompilerMessageSeverity.INFO) {
                return;
            }
            if (severity.isError()) {
                errors = true;
            }
            delegate.report(severity, message, location);
        }
    }

    private static final class RecordingState {
        boolean sawIteration = false;
        boolean allIncremental = true;
        final Set<String> compiledFiles = new LinkedHashSet<>();
        final List<String> fallbackReasons = new ArrayList<>();
        final Path projPath;
        final BuildMetricsReporterImpl<BuildTimeMetric, BuildPerformanceMetric> metricsImpl =
            new BuildMetricsReporterImpl<>();

        RecordingState(File projDir) {
            this.projPath = projDir.toPath().toAbsolutePath().normalize();
        }

        String displayFile(File f) {
            try {
                Path p = f.toPath().toAbsolutePath().normalize();
                if (p.startsWith(projPath)) {
                    return projPath.relativize(p).toString();
                }
                return p.toString();
            } catch (Throwable ignored) {
                return f.getPath();
            }
        }

        void addReason(String r) {
            if (r == null) return;
            String clean = r.replace('\r', ' ').replace('\n', ' ').trim();
            if (clean.isEmpty()) return;
            if (!fallbackReasons.contains(clean)) {
                fallbackReasons.add(clean);
            }
        }
    }

    private static BuildReporter<BuildTimeMetric, BuildPerformanceMetric> makeReporter(
            final RecordingState st) {
        ICReporter ic = new ICReporter() {
            @Override
            public void report(Function0<String> message, ReportSeverity severity) {
                if (message == null) return;
                try {
                    String m = message.invoke();
                    if (m != null && (m.contains("Non-incremental")
                            || m.contains("non-incremental")
                            || m.contains("Cannot perform")
                            || m.contains("rebuild"))) {
                        st.addReason(m);
                    }
                } catch (Throwable ignored) {}
            }

            @Override
            public void reportCompileIteration(
                    boolean incremental,
                    Collection<? extends File> sourceFiles,
                    ExitCode exitCode) {
                st.sawIteration = true;
                if (!incremental) {
                    st.allIncremental = false;
                }
                if (sourceFiles != null) {
                    for (File f : sourceFiles) {
                        st.compiledFiles.add(st.displayFile(f));
                    }
                }
            }

            @Override
            public void reportMarkDirtyClass(Iterable<? extends File> files, String classFqName) {}

            @Override
            public void reportMarkDirtyMember(
                    Iterable<? extends File> files, String scope, String name) {}

            @Override
            public void reportMarkDirty(Iterable<? extends File> files, String reason) {}
        };

        BuildMetricsReporter<BuildTimeMetric, BuildPerformanceMetric> metrics =
                new BuildMetricsReporter<BuildTimeMetric, BuildPerformanceMetric>() {
            @Override public void startMeasure(BuildTimeMetric m) { st.metricsImpl.startMeasure(m); }
            @Override public void endMeasure(BuildTimeMetric m) { st.metricsImpl.endMeasure(m); }
            @Override public void addTimeMetricNs(BuildTimeMetric m, long ns) { st.metricsImpl.addTimeMetricNs(m, ns); }
            @Override public void addTimeMetricMs(BuildTimeMetric m, long ms) { st.metricsImpl.addTimeMetricMs(m, ms); }
            @Override public void addMetric(BuildPerformanceMetric m, long v) { st.metricsImpl.addMetric(m, v); }
            @Override public void addTimeMetric(BuildPerformanceMetric m) { st.metricsImpl.addTimeMetric(m); }
            @Override public void addGcMetric(String s, GcMetric m) { st.metricsImpl.addGcMetric(s, m); }
            @Override public void startGcMetric(String s, GcMetric m) { st.metricsImpl.startGcMetric(s, m); }
            @Override public void endGcMetric(String s, GcMetric m) { st.metricsImpl.endGcMetric(s, m); }
            @Override
            public void addAttribute(BuildAttribute a) {
                if (a != null) {
                    st.addReason(a.getReadableString());
                    st.metricsImpl.addAttribute(a);
                }
            }
            @Override
            public BuildMetrics<BuildTimeMetric, BuildPerformanceMetric> getMetrics() {
                return st.metricsImpl.getMetrics();
            }
            @Override
            public void addMetrics(
                    BuildMetrics<? extends BuildTimeMetric, ? extends BuildPerformanceMetric> m) {
                st.metricsImpl.addMetrics(m);
            }
        };

        return new BuildReporter<>(ic, metrics);
    }

    private static IncrementalCompilationFeatures createFeatures() {
        try {
            // (usePreciseJavaTracking, withAbiSnapshot, preciseCompilationResultsBackup,
            //  keepIncrementalCompilationCachesInMemory,
            //  enableUnsafeIncrementalCompilationForMultiplatform,
            //  enableMonotonousIncrementalCompileSetExpansion)
            Constructor<IncrementalCompilationFeatures> ctor =
                IncrementalCompilationFeatures.class.getConstructor(
                    boolean.class, boolean.class, boolean.class,
                    boolean.class, boolean.class, boolean.class);
            // preciseCompilationResultsBackup=false avoids a Kotlin 2.5.0 revert bug
            // where retrying after a syntax error hits spurious "conflicting overloads".
            // keepIncrementalCompilationCachesInMemory=true keeps IC map mutations buffered
            // in RAM during the transaction rather than flushing to disk piecemeal.
            return ctor.newInstance(false, false, false, true, false, false);
        } catch (Throwable ignored) {
            return new IncrementalCompilationFeatures();
        }
    }

    public static int compile(
            File icDir,
            File outDir,
            File shrunkDir,
            File projDir,
            boolean isIncremental,
            List<File> modFiles,
            List<File> remFiles,
            List<File> srcs,
            String[] cflags,
            PrintStream ps) throws Exception {

        long tStartNs = System.nanoTime();
        icDir = icDir.toPath().toAbsolutePath().normalize().toFile();
        outDir = outDir.toPath().toAbsolutePath().normalize().toFile();
        shrunkDir = shrunkDir.toPath().toAbsolutePath().normalize().toFile();
        projDir = projDir.toPath().toAbsolutePath().normalize().toFile();
        icDir.mkdirs();
        outDir.mkdirs();
        shrunkDir.mkdirs();

        K2JVMCompiler compiler = new K2JVMCompiler();
        K2JVMCompilerArguments k2 = compiler.createArguments();
        compiler.parseArguments(cflags, k2);
        // Required in Kotlin 2.x (verified on 2.5.0): without this flag,
        // JvmConfigurationUpdater.setupIncrementalCompilationServices returns early
        // and skips ICFileMappingTracker, leaving caches-jvm/jvm/ empty and breaking
        // ABI-dependent caller recompilation.
        try {
            Method setIc = k2.getClass().getMethod("setIncrementalCompilation", Boolean.class);
            setIc.invoke(k2, Boolean.TRUE);
        } catch (Throwable ignored) {}

        ClasspathChanges cpChanges;
        ChangedFiles cf;
        if (isIncremental) {
            cpChanges = new ClasspathChanges.ClasspathSnapshotEnabled.IncrementalRun.NoChanges(
                new ClasspathSnapshotFiles(Collections.emptyList(), shrunkDir));
            cf = new ChangedFiles.DeterminableFiles.Known(modFiles, remFiles, false);
        } else {
            cpChanges = new ClasspathChanges.ClasspathSnapshotEnabled.NotAvailableDueToMissingClasspathSnapshot(
                new ClasspathSnapshotFiles(Collections.emptyList(), shrunkDir));
            cf = ChangedFiles.DeterminableFiles.ToBeComputed.INSTANCE;
        }

        Constructor<?>[] ctors = IncrementalJvmCompilerRunner.class.getConstructors();
        Constructor<?> targetCtor = null;
        for (Constructor<?> c : ctors) {
            Class<?>[] p = c.getParameterTypes();
            if (p.length == 9 || p.length == 10) {
                targetCtor = c;
                break;
            }
        }
        if (targetCtor == null) {
            throw new IllegalStateException("Could not find suitable IncrementalJvmCompilerRunner constructor");
        }

        RecordingState st = new RecordingState(projDir);
        BuildReporter<BuildTimeMetric, BuildPerformanceMetric> reporter = makeReporter(st);
        IncrementalCompilationFeatures features = createFeatures();

        ensureFastJarCacheState(cflags);

        Object runner;
        if (targetCtor.getParameterTypes().length == 10) {
            runner = targetCtor.newInstance(
                icDir,
                reporter,
                Arrays.asList(outDir, icDir, shrunkDir),
                cpChanges,
                new HashSet<>(Arrays.asList("kt", "kts")),
                features,
                false,
                (org.jetbrains.kotlin.progress.CompilationCanceledStatus) () -> {},
                LookupTracker.DO_NOTHING.INSTANCE,
                CACHED_PLUGINS_LOADER
            );
        } else {
            runner = targetCtor.newInstance(
                icDir,
                reporter,
                Arrays.asList(outDir, icDir, shrunkDir),
                cpChanges,
                new HashSet<>(Arrays.asList("kt", "kts")),
                features,
                false,
                (org.jetbrains.kotlin.progress.CompilationCanceledStatus) () -> {},
                LookupTracker.DO_NOTHING.INSTANCE
            );
        }

        Method compileMethod = null;
        for (Method m : runner.getClass().getMethods()) {
            if ("compile".equals(m.getName())) {
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length == 5 || pt.length == 6) {
                    compileMethod = m;
                    break;
                }
            }
        }
        if (compileMethod == null) {
            throw new IllegalStateException("Could not find IncrementalCompilerRunner.compile method");
        }

        java.io.ByteArrayOutputStream diagBuf = new java.io.ByteArrayOutputStream();
        PrintStream diagPs = new PrintStream(diagBuf, true, java.nio.charset.StandardCharsets.UTF_8);
        MessageCollector mc = new FilteredMessageCollector(
            new PrintingMessageCollector(diagPs, MessageRenderer.PLAIN_RELATIVE_PATHS, false));
        FileLocations loc = new FileLocations(projDir, icDir);
        long tSetupDoneNs = System.nanoTime();

        ExitCode ec;
        if (compileMethod.getParameterTypes().length == 6) {
            Class<?> cfgClass = compileMethod.getParameterTypes()[5];
            Constructor<?> cfgCtor = cfgClass.getConstructor(Map.class, List.class);
            Object cfgObj = cfgCtor.newInstance(Collections.emptyMap(), Collections.emptyList());
            ec = (ExitCode) compileMethod.invoke(runner, srcs, k2, mc, cf, loc, cfgObj);
        } else {
            ec = (ExitCode) compileMethod.invoke(runner, srcs, k2, mc, cf, loc);
        }
        long tCompileDoneNs = System.nanoTime();
        diagPs.flush();

        boolean effectiveInc = st.sawIteration && st.allIncremental;
        ps.println("RBUILD_IC_MODE=" + (effectiveInc ? "inc" : "full"));
        if (!effectiveInc && !st.fallbackReasons.isEmpty()) {
            ps.println("RBUILD_IC_REASON=" + String.join("; ", st.fallbackReasons));
        }
        ps.println("RBUILD_IC_METRIC=java_setup=" + ((tSetupDoneNs - tStartNs) / 1_000_000L));
        ps.println("RBUILD_IC_METRIC=java_compile=" + ((tCompileDoneNs - tSetupDoneNs) / 1_000_000L));
        try {
            Map<BuildTimeMetric, Long> btMap = st.metricsImpl.getMetrics().getBuildTimes().buildTimesMapMs();
            for (Map.Entry<BuildTimeMetric, Long> entry : btMap.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null && entry.getValue() > 0) {
                    ps.println("RBUILD_IC_METRIC=" + entry.getKey().getName() + "=" + entry.getValue());
                }
            }
        } catch (Throwable ignored) {}
        for (String f : st.compiledFiles) {
            ps.println("RBUILD_IC_FILE=" + f);
        }
        ps.print(diagBuf.toString(java.nio.charset.StandardCharsets.UTF_8));
        ps.flush();

        return ec != null ? ec.getCode() : 1;
    }
}
"#;

#[derive(Debug, Clone)]
pub struct DaemonState {
    pub port: u16,
    pub pid: u64,
    pub token: String,
    pub fingerprint: String,
    pub proto_ok: bool,
}

fn daemon_dir(cache_root: &Path) -> PathBuf {
    cache_root.join("worker")
}

fn state_path(cache_root: &Path) -> PathBuf {
    daemon_dir(cache_root).join("kt-daemon.state")
}

fn read_state(cache_root: &Path) -> Option<DaemonState> {
    let raw = fs::read_to_string(state_path(cache_root)).ok()?;
    let mut lines = raw.lines();
    let port = lines.next()?.trim().parse::<u16>().ok()?;
    let pid = lines.next()?.trim().parse::<u64>().ok()?;
    let token = lines.next()?.trim().to_string();
    let fingerprint = lines.next()?.trim().to_string();
    let proto_ok = lines.next().is_some_and(|l| l.trim() == "proto=6");
    if token.is_empty() {
        return None;
    }
    Some(DaemonState {
        port,
        pid,
        token,
        fingerprint,
        proto_ok,
    })
}

fn token_eq_constant_time(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn generate_token() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut seed = Vec::with_capacity(128);
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 32];
        if f.read_exact(&mut buf).is_ok() {
            seed.extend_from_slice(&buf);
        }
    }
    // Additional entropy sources strengthen the fallback when /dev/urandom is
    // unavailable (e.g. restricted containers / sandboxes).
    if seed.is_empty() {
        if let Ok(uuid) = fs::read_to_string("/proc/sys/kernel/random/uuid") {
            seed.extend_from_slice(uuid.trim().as_bytes());
        }
        if let Ok(mut f) = fs::File::open("/dev/random") {
            let mut buf = [0u8; 16];
            if f.read_exact(&mut buf).is_ok() {
                seed.extend_from_slice(&buf);
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    seed.extend_from_slice(&nanos.to_le_bytes());
    let stack_marker = 0u8;
    let stack_addr = &stack_marker as *const u8 as usize;
    seed.extend_from_slice(&stack_addr.to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(format!("{:?}", thread::current().id()).as_bytes());
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write(&seed);
    seed.extend_from_slice(&hasher.finish().to_le_bytes());
    sha256_bytes(&seed)[..32].to_string()
}

/// Cache keys for the two independently-compiled Kotlin daemon pieces.
/// `RbuildKtDaemon.java` is keyed by the Kotlin version + core source, while
/// `RbuildKtIncrementalRunner.java` is keyed solely by its own source, so
/// editing one only recompiles that one.
fn daemon_artifact_keys(kotlinc_fingerprint: &str) -> (String, String) {
    let core_key = sha256_bytes(
        format!("kt-daemon-core-v7|{kotlinc_fingerprint}|{KT_DAEMON_JAVA}").as_bytes(),
    );
    let ic_key = sha256_bytes(format!("kt-daemon-ic-v1|{KT_INCREMENTAL_JAVA}").as_bytes());
    (core_key, ic_key)
}

struct CompiledDaemonDirs {
    core: PathBuf,
    ic: Option<PathBuf>,
}

impl CompiledDaemonDirs {
    fn classpath_entries(&self) -> Vec<String> {
        let mut out = vec![self.core.display().to_string()];
        if let Some(ic) = &self.ic {
            out.push(ic.display().to_string());
        }
        out
    }
}

fn ensure_compiled_daemon(
    toolchain: &Toolchain,
    compiler_jar: &Path,
    cache_root: &Path,
) -> Result<CompiledDaemonDirs, String> {
    let (core_key, ic_key) = daemon_artifact_keys(&toolchain.kotlinc_fingerprint);
    let core_dir = daemon_dir(cache_root).join(format!("kt-core-{}", &core_key[..12]));
    let ic_dir = daemon_dir(cache_root).join(format!("kt-ic-{}", &ic_key[..12]));

    // 1. Core daemon runner: only relies on invariant CLI compiler classes.
    if !core_dir.join("RbuildKtDaemon.class").is_file() {
        fs::create_dir_all(&core_dir)
            .map_err(|e| format!("failed to create {}: {e}", core_dir.display()))?;
        let src_file = core_dir.join("RbuildKtDaemon.java");
        fs::write(&src_file, KT_DAEMON_JAVA)
            .map_err(|e| format!("failed to write {}: {e}", src_file.display()))?;
        let out = Command::new(&toolchain.javac)
            .arg("--release")
            .arg("11")
            .arg("-cp")
            .arg(compiler_jar)
            .arg("-d")
            .arg(&core_dir)
            .arg(&src_file)
            .output()
            .map_err(|e| format!("failed to spawn javac for Kotlin daemon: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "failed to compile RbuildKtDaemon.java:\n{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }

    // 2. Incremental companion runner: supports Kotlin 2.3.x, 2.4.x, and 2.5.0+.
    // A failure here MUST NEVER prevent the normal Kotlin daemon from starting.
    if !ic_dir.join("RbuildKtIncrementalRunner.class").is_file()
        && fs::create_dir_all(&ic_dir).is_ok()
    {
        let ic_src_file = ic_dir.join("RbuildKtIncrementalRunner.java");
        if fs::write(&ic_src_file, KT_INCREMENTAL_JAVA).is_ok() {
            let ic_out = Command::new(&toolchain.javac)
                .arg("--release")
                .arg("11")
                .arg("-cp")
                .arg(compiler_jar)
                .arg("-d")
                .arg(&ic_dir)
                .arg(&ic_src_file)
                .output();
            let wdir = daemon_dir(cache_root);
            let _ = fs::create_dir_all(&wdir);
            let err_path = wdir.join("ic-runner-error.txt");
            if let Ok(res) = ic_out {
                if !res.status.success() {
                    let stderr = String::from_utf8_lossy(&res.stderr);
                    let first_line = stderr
                        .lines()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("unknown javac error")
                        .trim();
                    let _ = fs::write(&err_path, first_line);
                    if let Ok(mut f) = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(wdir.join("kt-daemon.log"))
                    {
                        let _ = writeln!(
                            f,
                            "note: RbuildKtIncrementalRunner compile failed (falling back to standard daemon):\n{stderr}"
                        );
                    }
                } else {
                    let _ = fs::remove_file(&err_path);
                }
            }
        }
    }

    let ic = if ic_dir.join("RbuildKtIncrementalRunner.class").is_file() {
        Some(ic_dir)
    } else {
        None
    };
    Ok(CompiledDaemonDirs { core: core_dir, ic })
}

fn connect(port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = ("127.0.0.1", port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "no loopback address".to_string())?;
    TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())
}

pub fn daemon_status(cache_root: &Path) -> Option<DaemonState> {
    let st = read_state(cache_root)?;
    let mut stream = connect(st.port, Duration::from_millis(1000)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .write_all(format!("{}\nPING\n", st.token).as_bytes())
        .ok()?;
    stream.flush().ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    if line.trim() == "OK" {
        Some(st)
    } else {
        None
    }
}

pub fn stop_daemon(cache_root: &Path) -> Result<bool, String> {
    let Some(st) = read_state(cache_root) else {
        return Ok(false);
    };
    if let Ok(mut stream) = connect(st.port, Duration::from_millis(1000)) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.write_all(format!("{}\nSTOP\n", st.token).as_bytes());
        let _ = stream.flush();
        let mut resp = String::new();
        let _ = BufReader::new(stream).read_line(&mut resp);
    }
    let sp = state_path(cache_root);
    if sp.exists() {
        let _ = fs::remove_file(sp);
    }
    Ok(true)
}

pub fn ensure_daemon_running(
    toolchain: &Toolchain,
    cache_root: &Path,
) -> Result<DaemonState, String> {
    let _start_lock = crate::lock::FileLock::acquire(
        &daemon_dir(cache_root).join("kt-daemon.start.lock"),
        "Kotlin daemon startup",
        Some(Duration::from_secs(60)),
    )?;
    if let Some(st) = daemon_status(cache_root) {
        if st.proto_ok && st.fingerprint == toolchain.kotlinc_fingerprint {
            return Ok(st);
        }
        let _ = stop_daemon(cache_root);
    }

    let compiler_jar = toolchain
        .kotlin_compiler_jar
        .as_ref()
        .ok_or_else(|| "kotlin-compiler.jar not found next to kotlinc".to_string())?;
    let compiled_daemon = ensure_compiled_daemon(toolchain, compiler_jar, cache_root)?;
    let wdir = daemon_dir(cache_root);
    fs::create_dir_all(&wdir).map_err(|e| format!("failed to create {}: {e}", wdir.display()))?;

    let sp = state_path(cache_root);
    let _ = fs::remove_file(&sp);

    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(wdir.join("kt-daemon.log"))
        .map_err(|e| format!("failed to open daemon log: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("failed to clone log handle: {e}"))?;

    let token = generate_token();
    let mut cp_parts = vec![compiler_jar.display().to_string()];
    cp_parts.extend(compiled_daemon.classpath_entries());
    let cp = cp_parts.join(":");
    let mut cmd = Command::new(&toolchain.java);
    cmd.arg(jvm_heap_arg_for(JvmHeapProfile::Kotlinc));
    for flag in jvm_gc_args() {
        cmd.arg(flag);
    }
    cmd.arg("-cp")
        .arg(cp)
        .arg("RbuildKtDaemon")
        .arg(&sp)
        .arg(&toolchain.kotlinc_fingerprint)
        .arg(daemon_idle_secs().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn Kotlin daemon: {e}"))?;
    // Pass the auth token on stdin (never argv) and close the pipe.
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = writeln!(stdin, "{token}") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to pass auth token to Kotlin daemon: {e}"));
        }
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    // Poll fast at first (daemon usually becomes ready within a few ms of
    // writing the state file), backing off up to 80 ms to avoid busy-waking.
    let mut poll_ms = 20u64;
    while Instant::now() < deadline {
        if let Some(st) = daemon_status(cache_root) {
            if token_eq_constant_time(&st.token, &token) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&sp, fs::Permissions::from_mode(0o600));
                }
                return Ok(st);
            }
        }
        thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms * 2).min(80);
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(
        "Kotlin daemon did not start within 30s (check .rbuild-cache/worker/kt-daemon.log)"
            .to_string(),
    )
}

/// Runs `K2JVMCompiler.exec` inside the warm resident Kotlin daemon.
/// Returns `Ok(output)` on exit code 0, or `Err(diagnostics)` on compilation error.
pub fn compile_with_daemon(state: &DaemonState, args: &[String]) -> Result<String, String> {
    let abs_args = absolutize_kotlinc_flags(args, true);
    if abs_args
        .iter()
        .any(|a| a.contains('\n') || a.contains('\r'))
    {
        return Err("kotlinc argument contains newline".to_string());
    }
    let mut stream = connect(state.port, Duration::from_secs(2))
        .map_err(|e| format!("daemon connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| e.to_string())?;

    let mut req = String::new();
    req.push_str(&state.token);
    req.push_str("\nCOMPILE\n");
    req.push_str(&abs_args.len().to_string());
    req.push('\n');
    for a in &abs_args {
        req.push_str(a);
        req.push('\n');
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("daemon write failed: {e}"))?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut tag = String::new();
    reader
        .read_line(&mut tag)
        .map_err(|e| format!("daemon read failed: {e}"))?;
    if tag.trim() != "RESULT" {
        let mut msg = String::new();
        let _ = reader.read_line(&mut msg);
        return Err(format!(
            "daemon protocol error: {} {}",
            tag.trim(),
            msg.trim()
        ));
    }
    let mut code_line = String::new();
    reader
        .read_line(&mut code_line)
        .map_err(|e| format!("daemon exit code read failed: {e}"))?;
    let exit_code: i32 = code_line
        .trim()
        .parse()
        .map_err(|_| format!("invalid exit code from daemon: {code_line}"))?;

    let mut len_line = String::new();
    reader
        .read_line(&mut len_line)
        .map_err(|e| format!("daemon payload length read failed: {e}"))?;
    let len: usize = len_line
        .trim()
        .parse()
        .map_err(|_| format!("invalid payload length from daemon: {len_line}"))?;

    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("daemon payload read failed: {e}"))?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    if exit_code != 0 {
        return Err(format!("kotlinc daemon exited with {exit_code}\n{text}"));
    }
    Ok(text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IcManifest {
    cp_hash: String,
    flags_hash: String,
    files: BTreeMap<String, String>,
}

impl IcManifest {
    fn parse(raw: &str) -> Option<Self> {
        let mut lines = raw.lines();
        if lines.next()?.trim() != "ic-manifest-v1" {
            return None;
        }
        let cp_hash = lines.next()?.strip_prefix("cp=")?.trim().to_string();
        let flags_hash = lines.next()?.strip_prefix("flags=")?.trim().to_string();
        let mut files = BTreeMap::new();
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let (hash, path) = line.split_once('|')?;
            files.insert(path.to_string(), hash.to_string());
        }
        Some(Self {
            cp_hash,
            flags_hash,
            files,
        })
    }

    fn serialize(&self) -> String {
        let mut out = format!(
            "ic-manifest-v1\ncp={}\nflags={}\n",
            self.cp_hash, self.flags_hash
        );
        for (path, hash) in &self.files {
            out.push_str(hash);
            out.push('|');
            out.push_str(path);
            out.push('\n');
        }
        out
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SourceDiff {
    incremental_possible: bool,
    invalidated_reason: Option<String>,
    modified: Vec<PathBuf>,
    removed: Vec<PathBuf>,
}

fn compute_source_diff(
    prev: Option<&IcManifest>,
    cp_hash: &str,
    flags_hash: &str,
    current_hashes: &BTreeMap<String, String>,
    snapshot_exists: bool,
    classes_exist: bool,
) -> SourceDiff {
    let Some(prev) = prev else {
        return SourceDiff {
            incremental_possible: false,
            invalidated_reason: None,
            modified: Vec::new(),
            removed: Vec::new(),
        };
    };
    let reason = if !snapshot_exists {
        Some("classpath snapshot missing".to_string())
    } else if !classes_exist {
        Some("previous compiled classes missing".to_string())
    } else if prev.cp_hash != cp_hash {
        Some("classpath changed".to_string())
    } else if prev.flags_hash != flags_hash {
        Some("compiler flags or Java sources changed".to_string())
    } else {
        None
    };
    if reason.is_some() {
        return SourceDiff {
            incremental_possible: false,
            invalidated_reason: reason,
            modified: Vec::new(),
            removed: Vec::new(),
        };
    }

    let mut modified = Vec::new();
    for (path, cur_hash) in current_hashes {
        match prev.files.get(path) {
            Some(old_hash) if old_hash == cur_hash => {}
            _ => modified.push(PathBuf::from(path)),
        }
    }
    let mut removed = Vec::new();
    for old_path in prev.files.keys() {
        if !current_hashes.contains_key(old_path) {
            removed.push(PathBuf::from(old_path));
        }
    }
    SourceDiff {
        incremental_possible: true,
        invalidated_reason: None,
        modified,
        removed,
    }
}

fn mark_dirty_hashes(
    current: &BTreeMap<String, String>,
    prev: Option<&IcManifest>,
    modified: &[PathBuf],
) -> BTreeMap<String, String> {
    let mut next = current.clone();
    let mod_set: BTreeSet<String> = modified.iter().map(|p| p.display().to_string()).collect();
    if let Some(p) = prev {
        for (k, v) in &p.files {
            if v == "DIRTY" && next.contains_key(k) {
                next.insert(k.clone(), "DIRTY".to_string());
            }
        }
    }
    for m in mod_set {
        if next.contains_key(&m) {
            next.insert(m, "DIRTY".to_string());
        }
    }
    next
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IcOutputMeta {
    incremental: Option<bool>,
    reason: Option<String>,
    compiled_files: Vec<String>,
    metrics: Vec<(String, u64)>,
    diagnostics: String,
}

fn parse_ic_output(raw: &str) -> IcOutputMeta {
    let mut incremental = None;
    let mut reason = None;
    let mut compiled_files = Vec::new();
    let mut metrics = Vec::new();
    let mut diag_lines = Vec::new();
    for line in raw.lines() {
        if let Some(mode) = line.strip_prefix("RBUILD_IC_MODE=") {
            incremental = match mode.trim() {
                "inc" => Some(true),
                "full" => Some(false),
                _ => None,
            };
        } else if let Some(r) = line.strip_prefix("RBUILD_IC_REASON=") {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                reason = Some(trimmed.to_string());
            }
        } else if let Some(m) = line.strip_prefix("RBUILD_IC_METRIC=") {
            if let Some((k, v)) = m.trim().split_once('=') {
                if let Ok(ms) = v.trim().parse::<u64>() {
                    metrics.push((k.trim().to_string(), ms));
                }
            }
        } else if let Some(f) = line.strip_prefix("RBUILD_IC_FILE=") {
            let trimmed = f.trim();
            if !trimmed.is_empty() {
                compiled_files.push(trimmed.to_string());
            }
        } else {
            diag_lines.push(line);
        }
    }
    IcOutputMeta {
        incremental,
        reason,
        compiled_files,
        metrics,
        diagnostics: diag_lines.join("\n"),
    }
}

/// Formats a compact human-readable list of compiled Kotlin files for stage output.
pub fn format_compiled_files_summary(files: &[String], total: usize) -> String {
    if files.is_empty() {
        return format!("0/{total} files");
    }
    let short_names: Vec<&str> = files
        .iter()
        .map(|f| f.rsplit(['/', '\\']).next().unwrap_or(f.as_str()))
        .collect();
    if short_names.len() <= 3 {
        format!("{}/{total}: {}", short_names.len(), short_names.join(", "))
    } else {
        format!(
            "{}/{total}: {}, +{} more",
            short_names.len(),
            short_names[..2].join(", "),
            short_names.len() - 2
        )
    }
}

fn absolutize_separated_paths(raw: &str, sep: char) -> String {
    raw.split(sep)
        .map(|entry| {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                String::new()
            } else {
                absolutize_path(Path::new(trimmed)).display().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

fn absolutize_kotlinc_flags(flags: &[String], include_positionals: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(flags.len());
    let mut i = 0;
    while i < flags.len() {
        let arg = &flags[i];
        if arg == "-d" {
            out.push(arg.clone());
            if let Some(next) = flags.get(i + 1) {
                out.push(absolutize_path(Path::new(next)).display().to_string());
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("-d=") {
            out.push(format!("-d={}", absolutize_path(Path::new(val)).display()));
        } else if arg == "-classpath" || arg == "-cp" {
            out.push(arg.clone());
            if let Some(next) = flags.get(i + 1) {
                out.push(absolutize_separated_paths(next, ':'));
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("-Xjava-source-roots=") {
            out.push(format!(
                "-Xjava-source-roots={}",
                absolutize_separated_paths(val, ',')
            ));
        } else if let Some(val) = arg.strip_prefix("-Xfriend-paths=") {
            out.push(format!(
                "-Xfriend-paths={}",
                absolutize_separated_paths(val, ',')
            ));
        } else if let Some(val) = arg.strip_prefix("-Xplugin=") {
            out.push(format!(
                "-Xplugin={}",
                absolutize_path(Path::new(val)).display()
            ));
        } else if arg == "-P" {
            out.push(arg.clone());
            if let Some(next) = flags.get(i + 1) {
                if let Some((lhs, rhs)) = next.split_once('=') {
                    if lhs.ends_with("reportsDestination") || lhs.ends_with("metricsDestination") {
                        out.push(format!(
                            "{lhs}={}",
                            absolutize_path(Path::new(rhs)).display()
                        ));
                        i += 2;
                        continue;
                    }
                }
                out.push(next.clone());
                i += 2;
                continue;
            }
        } else if arg == "-jvm-target"
            || arg == "-module-name"
            || arg == "-language-version"
            || arg == "-api-version"
            || arg == "-jdk-home"
            || arg == "-kotlin-home"
        {
            out.push(arg.clone());
            if let Some(next) = flags.get(i + 1) {
                out.push(next.clone());
                i += 2;
                continue;
            }
        } else if include_positionals {
            if let Some(at_path) = arg.strip_prefix('@') {
                out.push(format!(
                    "@{}",
                    absolutize_path(Path::new(at_path)).display()
                ));
            } else if !arg.starts_with('-')
                && (arg.ends_with(".kt") || arg.ends_with(".kts") || arg.ends_with(".java"))
            {
                out.push(absolutize_path(Path::new(arg)).display().to_string());
            } else {
                out.push(arg.clone());
            }
        } else {
            out.push(arg.clone());
        }
        i += 1;
    }
    out
}

fn short_reason(raw: &str) -> String {
    let first = raw
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("unknown error")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if first.chars().count() > 160 {
        let mut s: String = first.chars().take(157).collect();
        s.push_str("...");
        s
    } else {
        first
    }
}

enum DaemonIcResult {
    Compiled(IcOutputMeta),
    Fallback(String),
}

struct DaemonIcCall<'a> {
    state: &'a DaemonState,
    ic_dir: &'a Path,
    out_dir: &'a Path,
    shrunk_dir: &'a Path,
    proj_dir: &'a Path,
    incremental: bool,
    modified: &'a [PathBuf],
    removed: &'a [PathBuf],
    srcs: &'a [PathBuf],
    flags: &'a [String],
}

fn send_ic_compile(call: DaemonIcCall<'_>) -> Result<DaemonIcResult, String> {
    let check_line = |s: &str| s.contains('\n') || s.contains('\r');
    if call.flags.iter().any(|a| check_line(a))
        || call
            .srcs
            .iter()
            .any(|p| check_line(&p.display().to_string()))
    {
        return Err("kotlinc IC argument contains newline".to_string());
    }
    let mut stream = connect(call.state.port, Duration::from_secs(2))
        .map_err(|e| format!("daemon connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| e.to_string())?;

    let mut req = String::new();
    req.push_str(&call.state.token);
    req.push_str("\nIC_COMPILE\n");
    req.push_str(&format!("{}\n", call.ic_dir.display()));
    req.push_str(&format!("{}\n", call.out_dir.display()));
    req.push_str(&format!("{}\n", call.shrunk_dir.display()));
    req.push_str(&format!("{}\n", call.proj_dir.display()));
    req.push_str(if call.incremental { "1\n" } else { "0\n" });

    req.push_str(&format!("{}\n", call.modified.len()));
    for p in call.modified {
        req.push_str(&p.display().to_string());
        req.push('\n');
    }
    req.push_str(&format!("{}\n", call.removed.len()));
    for p in call.removed {
        req.push_str(&p.display().to_string());
        req.push('\n');
    }
    req.push_str(&format!("{}\n", call.srcs.len()));
    for p in call.srcs {
        req.push_str(&p.display().to_string());
        req.push('\n');
    }
    req.push_str(&format!("{}\n", call.flags.len()));
    for a in call.flags {
        req.push_str(a);
        req.push('\n');
    }

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("daemon write failed: {e}"))?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut tag = String::new();
    reader
        .read_line(&mut tag)
        .map_err(|e| format!("daemon read failed: {e}"))?;
    let tag_trim = tag.trim();
    if tag_trim == "IC_FALLBACK" {
        let mut len_line = String::new();
        reader
            .read_line(&mut len_line)
            .map_err(|e| format!("daemon length read failed: {e}"))?;
        let len: usize = len_line.trim().parse().unwrap_or(0);
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("daemon payload read failed: {e}"))?;
        }
        return Ok(DaemonIcResult::Fallback(
            String::from_utf8_lossy(&buf).into_owned(),
        ));
    }
    if tag_trim != "RESULT" {
        let mut msg = String::new();
        let _ = reader.read_line(&mut msg);
        return Err(format!("daemon protocol error: {tag_trim} {}", msg.trim()));
    }
    let mut code_line = String::new();
    reader
        .read_line(&mut code_line)
        .map_err(|e| format!("daemon exit code read failed: {e}"))?;
    let exit_code: i32 = code_line
        .trim()
        .parse()
        .map_err(|_| format!("invalid exit code from daemon: {code_line}"))?;

    let mut len_line = String::new();
    reader
        .read_line(&mut len_line)
        .map_err(|e| format!("daemon payload length read failed: {e}"))?;
    let len: usize = len_line
        .trim()
        .parse()
        .map_err(|_| format!("invalid payload length from daemon: {len_line}"))?;

    let mut buf = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("daemon payload read failed: {e}"))?;
    }
    let text = String::from_utf8_lossy(&buf);
    let meta = parse_ic_output(&text);
    if exit_code != 0 {
        return Err(format!(
            "kotlinc daemon exited with {exit_code}\n{}",
            meta.diagnostics
        ));
    }
    Ok(DaemonIcResult::Compiled(meta))
}

/// Plain SHA-256 of a Kotlin source file, reusing a hash computed by the
/// pipeline's CAS-key pass when available, otherwise reading the file.
fn source_content_sha256(
    src: &Path,
    precomputed: Option<&HashMap<String, String>>,
) -> Result<String, String> {
    let key = src.display().to_string();
    if let Some(hex) = precomputed.and_then(|map| map.get(&key)) {
        return Ok(hex.clone());
    }
    let data = fs::read(src).map_err(|e| format!("failed to hash {}: {e}", src.display()))?;
    Ok(sha256_bytes(&data))
}

fn dir_has_class_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if dir_has_class_files(&p) {
                return true;
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("class") {
            return true;
        }
    }
    false
}

/// Mirrors `src` into `dst`: every file in `src` is hard-linked (or copied) into
/// `dst`, and files/directories in `dst` that no longer exist in `src` are removed.
/// This replaces a separate "clear dst, then copy everything" pass: on the common
/// fresh work dir it only populates the directory, and on a reused dir it still
/// guarantees no stale `.class` files survive.
fn sync_dir_mirror(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
    let mut keep: HashSet<std::ffi::OsString> = HashSet::new();
    for entry in fs::read_dir(src).map_err(|e| format!("failed to read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("failed to read entry: {e}"))?;
        let name = entry.file_name();
        keep.insert(name.clone());
        let sp = entry.path();
        let dp = dst.join(&name);
        if sp.is_dir() {
            if dp.exists() && !dp.is_dir() {
                let _ = fs::remove_file(&dp);
            }
            sync_dir_mirror(&sp, &dp)?;
        } else {
            if dp.is_dir() {
                fs::remove_dir_all(&dp)
                    .map_err(|e| format!("failed to remove {}: {e}", dp.display()))?;
            } else if dp.exists() {
                let _ = fs::remove_file(&dp);
            }
            if fs::hard_link(&sp, &dp).is_err() {
                fs::copy(&sp, &dp).map_err(|e| {
                    format!("failed to copy {} -> {}: {e}", sp.display(), dp.display())
                })?;
            }
        }
    }
    for entry in fs::read_dir(dst).map_err(|e| format!("failed to read {}: {e}", dst.display()))? {
        let entry = entry.map_err(|e| format!("failed to read entry: {e}"))?;
        if keep.contains(&entry.file_name()) {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            fs::remove_dir_all(&p).map_err(|e| format!("failed to remove {}: {e}", p.display()))?;
        } else {
            fs::remove_file(&p).map_err(|e| format!("failed to remove {}: {e}", p.display()))?;
        }
    }
    Ok(())
}

fn clear_dir_contents(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()));
    }
    for entry in fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("failed to read entry: {e}"))?;
        let p = entry.path();
        if p.is_dir() {
            fs::remove_dir_all(&p).map_err(|e| format!("failed to remove {}: {e}", p.display()))?;
        } else {
            fs::remove_file(&p).map_err(|e| format!("failed to remove {}: {e}", p.display()))?;
        }
    }
    Ok(())
}

pub struct IncrementalKotlinRequest<'a> {
    pub label: &'a str,
    pub target_id: &'a str,
    pub project_dir: &'a Path,
    pub out_classes_dir: &'a Path,
    pub kt_sources: &'a [PathBuf],
    pub flags: &'a [String],
    pub cp_hash: &'a str,
    pub flags_hash: &'a str,
    pub toolchain: &'a Toolchain,
    pub cache_root: &'a Path,
    /// Optional plain SHA-256 per source file keyed by the absolutized path
    /// (computed while the pipeline hashes the same files for its CAS key),
    /// so IC does not re-read every `.kt` file on each build.
    pub precomputed_hashes: Option<&'a HashMap<String, String>>,
}

pub enum IcCompileOutcome {
    Compiled {
        incremental: bool,
        compiled_files: Vec<String>,
        fallback_reason: Option<String>,
        timings_ms: Vec<(String, u64)>,
    },
    CompiledOnDaemon {
        fallback_reason: String,
    },
    FallbackUnavailable(String),
}

fn fallback_to_warm_daemon(
    state: &DaemonState,
    flags: &[String],
    kt_sources: &[PathBuf],
    out_classes_dir: &Path,
    label: &str,
    reason: String,
) -> Result<IcCompileOutcome, String> {
    let _ = clear_dir_contents(out_classes_dir);
    let mut fallback_args = flags.to_vec();
    fallback_args.push("-d".to_string());
    fallback_args.push(out_classes_dir.display().to_string());
    for src in kt_sources {
        fallback_args.push(src.display().to_string());
    }
    match compile_with_daemon(state, &fallback_args) {
        Ok(_) => Ok(IcCompileOutcome::CompiledOnDaemon {
            fallback_reason: reason,
        }),
        Err(e) => {
            if e.starts_with("kotlinc daemon exited with") {
                Err(format!("[{label}] {e}"))
            } else {
                Ok(IcCompileOutcome::FallbackUnavailable(format!(
                    "{reason}; daemon full compile failed: {e}"
                )))
            }
        }
    }
}

/// Runs incremental Kotlin JVM compilation via `RbuildKtDaemon`'s `IncrementalJvmCompilerRunner`,
/// persisting incremental caches & compiled `.class` files in `<cache_root>/ic/<target_id>/`.
pub fn compile_incremental_with_daemon(
    req: IncrementalKotlinRequest<'_>,
) -> Result<IcCompileOutcome, String> {
    let t_total = Instant::now();
    let abs_proj_dir = absolutize_path(req.project_dir);
    let abs_out_classes_dir = absolutize_path(req.out_classes_dir);
    let abs_cache_root = absolutize_path(req.cache_root);
    let abs_sources: Vec<PathBuf> = req.kt_sources.iter().map(|p| absolutize_path(p)).collect();
    let abs_flags = absolutize_kotlinc_flags(req.flags, false);

    let t_hash = Instant::now();
    let mut current_hashes = BTreeMap::new();
    for src in &abs_sources {
        let key = src.display().to_string();
        let hex = source_content_sha256(src, req.precomputed_hashes)?;
        current_hashes.insert(key, hex);
    }

    let ic_root = abs_cache_root.join("ic").join(req.target_id);
    let _ic_cache_lock = crate::lock::FileLock::acquire(
        &abs_cache_root
            .join("ic")
            .join(format!("{}.lock", req.target_id)),
        &format!("Kotlin IC cache {}", req.target_id),
        Some(Duration::from_secs(300)),
    )?;
    let ic_caches = ic_root.join("caches");
    let ic_classes = ic_root.join("classes");
    let ic_shrunk = ic_root.join("cp-snap");
    let manifest_path = ic_root.join("ic-manifest.txt");

    let prev_manifest = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| IcManifest::parse(&s));
    let snapshot_exists = ic_shrunk.join("shrunk-classpath-snapshot.bin").is_file();
    let classes_exist = dir_has_class_files(&ic_classes);

    let diff = compute_source_diff(
        prev_manifest.as_ref(),
        req.cp_hash,
        req.flags_hash,
        &current_hashes,
        snapshot_exists,
        classes_exist,
    );
    let hash_diff_ms = t_hash.elapsed().as_millis() as u64;

    // No-op hit: sources, classpath, and flags are unchanged and the IC output
    // exists. Populate the output dir from the IC classes and return without
    // starting, waking, or even pinging the Kotlin daemon.
    if diff.incremental_possible && diff.modified.is_empty() && diff.removed.is_empty() {
        let t_sync = Instant::now();
        sync_dir_mirror(&ic_classes, &abs_out_classes_dir)?;
        let sync_ms = t_sync.elapsed().as_millis() as u64;
        return Ok(IcCompileOutcome::Compiled {
            incremental: true,
            compiled_files: Vec::new(),
            fallback_reason: None,
            timings_ms: vec![
                ("daemon_ready".to_string(), 0),
                ("hash_diff".to_string(), hash_diff_ms),
                ("sync_classes".to_string(), sync_ms),
            ],
        });
    }

    // Actual compilation is needed: now (and only now) make sure the daemon is up.
    let t_daemon = Instant::now();
    let state = match ensure_daemon_running(req.toolchain, &abs_cache_root) {
        Ok(s) => s,
        Err(e) => return Ok(IcCompileOutcome::FallbackUnavailable(e)),
    };
    let daemon_ready_ms = t_daemon.elapsed().as_millis() as u64;

    let mut full_flags = abs_flags.clone();
    full_flags.push("-d".to_string());
    full_flags.push(ic_classes.display().to_string());

    let mut do_incremental = diff.incremental_possible;
    let mut prior_warning = diff.invalidated_reason.clone();
    if !do_incremental {
        let _ = fs::remove_dir_all(&ic_root);
        fs::create_dir_all(&ic_caches)
            .map_err(|e| format!("failed to create {}: {e}", ic_caches.display()))?;
        fs::create_dir_all(&ic_classes)
            .map_err(|e| format!("failed to create {}: {e}", ic_classes.display()))?;
        fs::create_dir_all(&ic_shrunk)
            .map_err(|e| format!("failed to create {}: {e}", ic_shrunk.display()))?;
    }

    let t_ipc = Instant::now();
    let res = send_ic_compile(DaemonIcCall {
        state: &state,
        ic_dir: &ic_caches,
        out_dir: &ic_classes,
        shrunk_dir: &ic_shrunk,
        proj_dir: &abs_proj_dir,
        incremental: do_incremental,
        modified: &diff.modified,
        removed: &diff.removed,
        srcs: &abs_sources,
        flags: &full_flags,
    });

    let outcome = match res {
        Ok(DaemonIcResult::Compiled(meta)) => Ok(meta),
        Ok(DaemonIcResult::Fallback(reason)) if do_incremental => {
            let short = short_reason(&reason);
            prior_warning = Some(format!("incremental runner failed ({short})"));
            // Reset corrupt IC state and run one clean baseline IC build.
            do_incremental = false;
            let _ = fs::remove_dir_all(&ic_root);
            fs::create_dir_all(&ic_caches)
                .map_err(|e| format!("failed to create {}: {e}", ic_caches.display()))?;
            fs::create_dir_all(&ic_classes)
                .map_err(|e| format!("failed to create {}: {e}", ic_classes.display()))?;
            fs::create_dir_all(&ic_shrunk)
                .map_err(|e| format!("failed to create {}: {e}", ic_shrunk.display()))?;
            match send_ic_compile(DaemonIcCall {
                state: &state,
                ic_dir: &ic_caches,
                out_dir: &ic_classes,
                shrunk_dir: &ic_shrunk,
                proj_dir: &abs_proj_dir,
                incremental: false,
                modified: &[],
                removed: &[],
                srcs: &abs_sources,
                flags: &full_flags,
            }) {
                Ok(DaemonIcResult::Compiled(meta)) => Ok(meta),
                Ok(DaemonIcResult::Fallback(r2)) => {
                    return fallback_to_warm_daemon(
                        &state,
                        &abs_flags,
                        &abs_sources,
                        &abs_out_classes_dir,
                        req.label,
                        short_reason(&r2),
                    );
                }
                Err(e) => Err(e),
            }
        }
        Ok(DaemonIcResult::Fallback(reason)) => {
            return fallback_to_warm_daemon(
                &state,
                &abs_flags,
                &abs_sources,
                &abs_out_classes_dir,
                req.label,
                short_reason(&reason),
            );
        }
        Err(err) => Err(err),
    };
    let ipc_ms = t_ipc.elapsed().as_millis() as u64;

    match outcome {
        Ok(meta) => {
            let t_sync = Instant::now();
            let manifest = IcManifest {
                cp_hash: req.cp_hash.to_string(),
                flags_hash: req.flags_hash.to_string(),
                files: current_hashes,
            };
            fs::write(&manifest_path, manifest.serialize())
                .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;
            sync_dir_mirror(&ic_classes, &abs_out_classes_dir)?;
            let sync_ms = t_sync.elapsed().as_millis() as u64;
            let mut timings_ms = vec![
                ("daemon_ready".to_string(), daemon_ready_ms),
                ("hash_diff".to_string(), hash_diff_ms),
                ("ipc_total".to_string(), ipc_ms),
            ];
            timings_ms.extend(meta.metrics);
            timings_ms.push(("sync_classes".to_string(), sync_ms));
            timings_ms.push((
                "ic_fn_total".to_string(),
                t_total.elapsed().as_millis() as u64,
            ));

            let effective_inc = match meta.incremental {
                Some(v) => v,
                None => do_incremental,
            };
            let fallback_reason = if !effective_inc && (do_incremental || prior_warning.is_some()) {
                prior_warning
                    .or_else(|| meta.reason.as_deref().map(short_reason))
                    .or_else(|| {
                        Some("Kotlin compiler performed a non-incremental rebuild".to_string())
                    })
            } else {
                None
            };
            let compiled_files = if !meta.compiled_files.is_empty() {
                meta.compiled_files
            } else if do_incremental {
                diff.modified
                    .iter()
                    .map(|p| {
                        p.strip_prefix(&abs_proj_dir)
                            .unwrap_or(p)
                            .display()
                            .to_string()
                    })
                    .collect()
            } else {
                abs_sources
                    .iter()
                    .map(|p| {
                        p.strip_prefix(&abs_proj_dir)
                            .unwrap_or(p)
                            .display()
                            .to_string()
                    })
                    .collect()
            };
            Ok(IcCompileOutcome::Compiled {
                incremental: effective_inc,
                compiled_files,
                fallback_reason,
                timings_ms,
            })
        }
        Err(err) => {
            if err.starts_with("kotlinc daemon exited with") {
                if do_incremental {
                    let dirty_files =
                        mark_dirty_hashes(&current_hashes, prev_manifest.as_ref(), &diff.modified);
                    let dirty_manifest = IcManifest {
                        cp_hash: req.cp_hash.to_string(),
                        flags_hash: req.flags_hash.to_string(),
                        files: dirty_files,
                    };
                    let _ = fs::write(&manifest_path, dirty_manifest.serialize());
                } else {
                    let _ = fs::remove_file(&manifest_path);
                }
                return Err(format!("[{}] {err}", req.label));
            }
            fallback_to_warm_daemon(
                &state,
                &abs_flags,
                &abs_sources,
                &abs_out_classes_dir,
                req.label,
                short_reason(&err),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_core_and_ic_cache_keys_are_independent() {
        let (core_a, ic_a) = daemon_artifact_keys("kotlinc-fp-1");
        let (core_b, ic_b) = daemon_artifact_keys("kotlinc-fp-2");
        assert_eq!(core_a.len(), 64);
        assert_eq!(ic_a.len(), 64);
        // The core key depends on the kotlinc fingerprint; the IC key does not.
        assert_ne!(core_a, core_b);
        assert_eq!(ic_a, ic_b);
        // IC key depends only on KT_INCREMENTAL_JAVA, not on KT_DAEMON_JAVA.
        assert_eq!(
            ic_a,
            sha256_bytes(format!("kt-daemon-ic-v1|{KT_INCREMENTAL_JAVA}").as_bytes())
        );
        let dirs = CompiledDaemonDirs {
            core: PathBuf::from("/cache/kt-core-aaaa"),
            ic: Some(PathBuf::from("/cache/kt-ic-bbbb")),
        };
        assert_eq!(
            dirs.classpath_entries(),
            vec![
                "/cache/kt-core-aaaa".to_string(),
                "/cache/kt-ic-bbbb".to_string()
            ]
        );
        let dirs_no_ic = CompiledDaemonDirs {
            core: PathBuf::from("/cache/kt-core-aaaa"),
            ic: None,
        };
        assert_eq!(
            dirs_no_ic.classpath_entries(),
            vec!["/cache/kt-core-aaaa".to_string()]
        );
    }

    #[test]
    fn precomputed_hash_is_used_when_key_matches_and_read_fallback_otherwise() {
        let missing = Path::new("/definitely/not/a/real/Source.kt");
        let key = missing.display().to_string();
        let mut precomputed = HashMap::new();
        precomputed.insert(key.clone(), "abc123".to_string());
        assert_eq!(
            source_content_sha256(missing, Some(&precomputed)).unwrap(),
            "abc123"
        );
        // Missing key falls back to reading the file (which fails for a missing path).
        assert!(source_content_sha256(missing, None).is_err());
        let other: HashMap<String, String> = HashMap::new();
        assert!(source_content_sha256(missing, Some(&other)).is_err());

        // For an existing file, precomputed hash takes priority; fallback equals sha256 of content.
        let dir = std::env::temp_dir().join(format!("rbuild_ic_hash_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("A.kt");
        fs::write(&src, b"fun main() {}").unwrap();
        assert_eq!(
            source_content_sha256(&src, None).unwrap(),
            sha256_bytes(b"fun main() {}")
        );
        let existing_key = src.display().to_string();
        let mut override_map = HashMap::new();
        override_map.insert(existing_key, "override".to_string());
        assert_eq!(
            source_content_sha256(&src, Some(&override_map)).unwrap(),
            "override"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_dir_mirror_replaces_changed_and_removes_stale() {
        let dir =
            std::env::temp_dir().join(format!("rbuild_ic_mirror_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir_all(src.join("pkg")).unwrap();
        fs::create_dir_all(dst.join("pkg")).unwrap();
        fs::create_dir_all(dst.join("stale_dir")).unwrap();
        fs::write(src.join("pkg/Keep.class"), b"new-content").unwrap();
        fs::write(src.join("pkg/Fresh.class"), b"fresh").unwrap();
        fs::write(dst.join("pkg/Keep.class"), b"old-content").unwrap();
        fs::write(dst.join("pkg/Stale.class"), b"stale").unwrap();
        fs::write(dst.join("stale_dir/Old.class"), b"old").unwrap();

        sync_dir_mirror(&src, &dst).expect("mirror");
        assert_eq!(
            fs::read(dst.join("pkg/Keep.class")).unwrap(),
            b"new-content"
        );
        assert_eq!(fs::read(dst.join("pkg/Fresh.class")).unwrap(), b"fresh");
        assert!(!dst.join("pkg/Stale.class").exists());
        assert!(!dst.join("stale_dir").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_roundtrip_and_diff() {
        let mut files = BTreeMap::new();
        files.insert("/app/MainActivity.kt".to_string(), "aaa".to_string());
        files.insert("/app/Widget1.kt".to_string(), "bbb".to_string());
        files.insert("/app/OldFile.kt".to_string(), "ccc".to_string());

        let m = IcManifest {
            cp_hash: "cp1".to_string(),
            flags_hash: "fl1".to_string(),
            files,
        };
        let parsed = IcManifest::parse(&m.serialize()).expect("parse");
        assert_eq!(parsed, m);

        let mut next = BTreeMap::new();
        next.insert("/app/MainActivity.kt".to_string(), "aaa2".to_string());
        next.insert("/app/Widget1.kt".to_string(), "bbb".to_string());
        next.insert("/app/NewFile.kt".to_string(), "ddd".to_string());

        let diff = compute_source_diff(Some(&parsed), "cp1", "fl1", &next, true, true);
        assert!(diff.incremental_possible);
        assert_eq!(
            diff.modified,
            vec![
                PathBuf::from("/app/MainActivity.kt"),
                PathBuf::from("/app/NewFile.kt")
            ]
        );
        assert_eq!(diff.removed, vec![PathBuf::from("/app/OldFile.kt")]);

        // Classpath change forces non-incremental baseline with a clear reason.
        let cp_changed = compute_source_diff(Some(&parsed), "cp2", "fl1", &next, true, true);
        assert!(!cp_changed.incremental_possible);
        assert_eq!(
            cp_changed.invalidated_reason.as_deref(),
            Some("classpath changed")
        );

        let snap_missing = compute_source_diff(Some(&parsed), "cp1", "fl1", &next, false, true);
        assert!(!snap_missing.incremental_possible);
        assert_eq!(
            snap_missing.invalidated_reason.as_deref(),
            Some("classpath snapshot missing")
        );
    }

    #[test]
    fn dirty_marking_forces_recompile_after_revert() {
        let mut prev_files = BTreeMap::new();
        prev_files.insert("/app/MainActivity.kt".to_string(), "aaa".to_string());
        prev_files.insert("/app/Widget1.kt".to_string(), "bbb".to_string());
        let prev = IcManifest {
            cp_hash: "cp1".to_string(),
            flags_hash: "fl1".to_string(),
            files: prev_files,
        };

        let mut broken = BTreeMap::new();
        broken.insert(
            "/app/MainActivity.kt".to_string(),
            "broken_hash".to_string(),
        );
        broken.insert("/app/Widget1.kt".to_string(), "bbb".to_string());
        let dirty_map = mark_dirty_hashes(
            &broken,
            Some(&prev),
            &[PathBuf::from("/app/MainActivity.kt")],
        );
        assert_eq!(
            dirty_map.get("/app/MainActivity.kt").map(String::as_str),
            Some("DIRTY")
        );
        assert_eq!(
            dirty_map.get("/app/Widget1.kt").map(String::as_str),
            Some("bbb")
        );

        let dirty_manifest = IcManifest {
            cp_hash: "cp1".to_string(),
            flags_hash: "fl1".to_string(),
            files: dirty_map,
        };
        // Even if the user reverts MainActivity.kt back to "aaa", DIRTY != "aaa" triggers recompile.
        let mut reverted = BTreeMap::new();
        reverted.insert("/app/MainActivity.kt".to_string(), "aaa".to_string());
        reverted.insert("/app/Widget1.kt".to_string(), "bbb".to_string());
        let diff = compute_source_diff(Some(&dirty_manifest), "cp1", "fl1", &reverted, true, true);
        assert!(diff.incremental_possible);
        assert_eq!(diff.modified, vec![PathBuf::from("/app/MainActivity.kt")]);
    }

    #[test]
    fn parses_ic_output_and_formats_compiled_files() {
        let raw = "\
RBUILD_IC_MODE=inc
RBUILD_IC_FILE=app/src/main/java/Screen5.kt
RBUILD_IC_FILE=app/src/main/java/Main.kt
w: some warning
";
        let meta = parse_ic_output(raw);
        assert_eq!(meta.incremental, Some(true));
        assert_eq!(meta.reason, None);
        assert_eq!(
            meta.compiled_files,
            vec![
                "app/src/main/java/Screen5.kt".to_string(),
                "app/src/main/java/Main.kt".to_string()
            ]
        );
        assert_eq!(meta.diagnostics, "w: some warning");
        assert_eq!(
            format_compiled_files_summary(&meta.compiled_files, 42),
            "2/42: Screen5.kt, Main.kt"
        );

        let full_raw = "\
RBUILD_IC_MODE=full
RBUILD_IC_REASON=Unknown inputs changes
RBUILD_IC_FILE=a/One.kt
RBUILD_IC_FILE=a/Two.kt
RBUILD_IC_FILE=a/Three.kt
RBUILD_IC_FILE=a/Four.kt
";
        let full_meta = parse_ic_output(full_raw);
        assert_eq!(full_meta.incremental, Some(false));
        assert_eq!(full_meta.reason.as_deref(), Some("Unknown inputs changes"));
        assert_eq!(
            format_compiled_files_summary(&full_meta.compiled_files, 4),
            "4/4: One.kt, Two.kt, +2 more"
        );
    }

    #[test]
    fn absolutize_kotlinc_flags_converts_all_relative_paths() {
        let cwd = std::env::current_dir().unwrap();
        let flags = vec![
            "-jvm-target".to_string(),
            "11".to_string(),
            "-d".to_string(),
            "./out/classes".to_string(),
            "-classpath".to_string(),
            "./a.jar:./b/dir:/abs/c.jar".to_string(),
            "-Xjava-source-roots=./app/src/main/java,./out/gen".to_string(),
            "-Xplugin=./plug/compose.jar".to_string(),
            "-P".to_string(),
            "plugin:androidx.compose.compiler.plugins.kotlin:reportsDestination=./out/rep"
                .to_string(),
            "./app/Main.kt".to_string(),
        ];
        let out = absolutize_kotlinc_flags(&flags, true);
        assert_eq!(out[3], cwd.join("out/classes").display().to_string());
        assert_eq!(
            out[5],
            format!(
                "{}:{}:/abs/c.jar",
                cwd.join("a.jar").display(),
                cwd.join("b/dir").display()
            )
        );
        assert_eq!(
            out[6],
            format!(
                "-Xjava-source-roots={},{}",
                cwd.join("app/src/main/java").display(),
                cwd.join("out/gen").display()
            )
        );
        assert_eq!(
            out[7],
            format!("-Xplugin={}", cwd.join("plug/compose.jar").display())
        );
        assert_eq!(
            out[9],
            format!(
                "plugin:androidx.compose.compiler.plugins.kotlin:reportsDestination={}",
                cwd.join("out/rep").display()
            )
        );
        assert_eq!(out[10], cwd.join("app/Main.kt").display().to_string());
    }

    fn run_java_main(classes_dir: &Path, kotlin_stdlib: &Path, java_bin: &Path) -> String {
        let cp = format!("{}:{}", classes_dir.display(), kotlin_stdlib.display());
        let out = Command::new(java_bin)
            .arg("-cp")
            .arg(cp)
            .arg("testic.MainKt")
            .output()
            .expect("spawn java");
        assert!(
            out.status.success(),
            "java execution failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn kotlin_25_ic_correctness_end_to_end() {
        let Ok(tc) = crate::config::discover_toolchain(&crate::config::CliOverrides::default())
        else {
            if std::env::var_os("RBUILD_REQUIRE_IC_TESTS").is_some() {
                panic!(
                    "ANDROID_SDK_ROOT or kotlinc not found while RBUILD_REQUIRE_IC_TESTS is set"
                );
            }
            return;
        };
        if tc.kotlin_compiler_jar.is_none() {
            if std::env::var_os("RBUILD_REQUIRE_IC_TESTS").is_some() {
                panic!("kotlin-compiler.jar missing");
            }
            return;
        }

        let tmp =
            std::env::temp_dir().join(format!("rbuild-ic-correctness-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let proj = tmp.join("proj");
        let src_dir = proj.join("src");
        let out_classes = proj.join("classes");
        let cache_root = proj.join(".rbuild-cache");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&out_classes).unwrap();
        fs::create_dir_all(&cache_root).unwrap();

        let main_kt = src_dir.join("Main.kt");
        let helper_kt = src_dir.join("Helper.kt");
        let rename_kt = src_dir.join("RenameMe.kt");
        let extra_kt = src_dir.join("Extra.kt");

        fs::write(
            &helper_kt,
            r#"package testic
object ConstHolder {
    const val GREETING = "hello1"
}
fun greet(a: Int): String = "g:$a"
class Helper {
    fun tag(): String = "H"
}
"#,
        )
        .unwrap();
        fs::write(
            &rename_kt,
            r#"package testic
class Renamed {
    fun who(): String = "R1"
}
"#,
        )
        .unwrap();
        fs::write(
            &extra_kt,
            r#"package testic
class Extra {
    fun ping(): String = "P1"
}
"#,
        )
        .unwrap();
        fs::write(
            &main_kt,
            r#"package testic
fun main() {
    println("${greet(1)}|${ConstHolder.GREETING}|${Helper().tag()}|${Renamed().who()}|${Extra().ping()}")
}
"#,
        )
        .unwrap();

        let flags = vec![
            "-jvm-target".to_string(),
            "11".to_string(),
            "-no-stdlib".to_string(),
            "-module-name".to_string(),
            "ic-test".to_string(),
            "-classpath".to_string(),
            format!(
                "{}:{}",
                tc.android_jar.display(),
                tc.kotlin_stdlib.display()
            ),
        ];

        let run_ic = |srcs: &[PathBuf]| -> Result<IcCompileOutcome, String> {
            compile_incremental_with_daemon(IncrementalKotlinRequest {
                label: "ic-test",
                target_id: "ic-correctness-test",
                project_dir: &proj,
                out_classes_dir: &out_classes,
                kt_sources: srcs,
                flags: &flags,
                cp_hash: "cp-v1",
                flags_hash: "fl-v1",
                toolchain: &tc,
                cache_root: &cache_root,
                precomputed_hashes: None,
            })
        };

        // 0. Clean baseline compile
        let all4 = vec![
            main_kt.clone(),
            helper_kt.clone(),
            rename_kt.clone(),
            extra_kt.clone(),
        ];
        match run_ic(&all4).expect("baseline build") {
            IcCompileOutcome::Compiled { compiled_files, .. } => {
                assert_eq!(
                    compiled_files.len(),
                    4,
                    "baseline should compile all 4 files"
                );
            }
            _ => panic!("expected Compiled baseline outcome"),
        }
        assert_eq!(
            run_java_main(&out_classes, &tc.kotlin_stdlib, &tc.java),
            "g:1|hello1|H|R1|P1"
        );

        // 1. Changed function signature: greet(Int) -> greet(Int, String) without updating Main.kt
        fs::write(
            &helper_kt,
            r#"package testic
object ConstHolder {
    const val GREETING = "hello1"
}
fun greet(a: Int, b: String): String = "g:$a:$b"
class Helper {
    fun tag(): String = "H"
}
"#,
        )
        .unwrap();
        let sig_err = run_ic(&all4)
            .err()
            .expect("signature mismatch must fail Main.kt");
        assert!(
            sig_err.contains("Main.kt") || sig_err.contains("No value passed"),
            "unexpected error for signature mismatch: {sig_err}"
        );

        // Fix Main.kt -> incremental compile succeeds, Extra.kt & RenameMe.kt not recompiled
        fs::write(
            &main_kt,
            r#"package testic
fun main() {
    println("${greet(1, "x")}|${ConstHolder.GREETING}|${Helper().tag()}|${Renamed().who()}|${Extra().ping()}")
}
"#,
        )
        .unwrap();
        match run_ic(&all4).expect("fixed signature build") {
            IcCompileOutcome::Compiled {
                incremental,
                compiled_files,
                ..
            } => {
                assert!(
                    incremental,
                    "expected incremental compile after signature fix"
                );
                assert!(compiled_files.iter().any(|f| f.ends_with("Main.kt")));
                assert!(compiled_files.iter().any(|f| f.ends_with("Helper.kt")));
                assert!(!compiled_files.iter().any(|f| f.ends_with("Extra.kt")));
            }
            _ => panic!("expected Compiled outcome"),
        }
        assert_eq!(
            run_java_main(&out_classes, &tc.kotlin_stdlib, &tc.java),
            "g:1:x|hello1|H|R1|P1"
        );

        // 2. Changed const val constant WITHOUT touching Main.kt: must recompile Main.kt & inline hello2
        fs::write(
            &helper_kt,
            r#"package testic
object ConstHolder {
    const val GREETING = "hello2"
}
fun greet(a: Int, b: String): String = "g:$a:$b"
class Helper {
    fun tag(): String = "H"
}
"#,
        )
        .unwrap();
        match run_ic(&all4).expect("const val update build") {
            IcCompileOutcome::Compiled {
                incremental,
                compiled_files,
                ..
            } => {
                assert!(
                    incremental,
                    "expected incremental compile for const val change"
                );
                assert!(
                    compiled_files.iter().any(|f| f.ends_with("Main.kt")),
                    "const val change must trigger caller Main.kt recompile: {compiled_files:?}"
                );
                assert!(!compiled_files.iter().any(|f| f.ends_with("Extra.kt")));
            }
            _ => panic!("expected Compiled outcome"),
        }
        assert_eq!(
            run_java_main(&out_classes, &tc.kotlin_stdlib, &tc.java),
            "g:1:x|hello2|H|R1|P1"
        );

        // 3. Renamed class: Renamed -> RenamedV2 (first broken, then fixed)
        fs::write(
            &rename_kt,
            r#"package testic
class RenamedV2 {
    fun who(): String = "R2"
}
"#,
        )
        .unwrap();
        assert!(
            run_ic(&all4).is_err(),
            "renaming class without updating caller must fail compilation"
        );

        fs::write(
            &main_kt,
            r#"package testic
fun main() {
    println("${greet(1, "x")}|${ConstHolder.GREETING}|${Helper().tag()}|${RenamedV2().who()}|${Extra().ping()}")
}
"#,
        )
        .unwrap();
        match run_ic(&all4).expect("renamed class fixed build") {
            IcCompileOutcome::Compiled {
                incremental,
                compiled_files,
                ..
            } => {
                assert!(
                    incremental,
                    "expected incremental compile after class rename"
                );
                assert!(compiled_files.iter().any(|f| f.ends_with("Main.kt")));
                assert!(compiled_files.iter().any(|f| f.ends_with("RenameMe.kt")));
            }
            _ => panic!("expected Compiled outcome"),
        }
        assert!(
            !out_classes.join("testic/Renamed.class").exists(),
            "old Renamed.class must be removed"
        );
        assert!(
            out_classes.join("testic/RenamedV2.class").is_file(),
            "new RenamedV2.class must exist"
        );
        assert_eq!(
            run_java_main(&out_classes, &tc.kotlin_stdlib, &tc.java),
            "g:1:x|hello2|H|R2|P1"
        );

        // 4. Deleted file: remove Extra.kt while still referenced -> fail, then remove ref -> succeed & prune Extra.class
        fs::remove_file(&extra_kt).unwrap();
        let remaining3 = vec![main_kt.clone(), helper_kt.clone(), rename_kt.clone()];
        assert!(
            run_ic(&remaining3).is_err(),
            "deleting Extra.kt while Main.kt references it must fail"
        );

        fs::write(
            &main_kt,
            r#"package testic
fun main() {
    println("${greet(1, "x")}|${ConstHolder.GREETING}|${Helper().tag()}|${RenamedV2().who()}")
}
"#,
        )
        .unwrap();
        match run_ic(&remaining3).expect("deleted file fixed build") {
            IcCompileOutcome::Compiled {
                incremental,
                compiled_files,
                ..
            } => {
                assert!(
                    incremental,
                    "expected incremental compile after deleting Extra.kt"
                );
                assert!(compiled_files.iter().any(|f| f.ends_with("Main.kt")));
            }
            _ => panic!("expected Compiled outcome"),
        }
        assert!(
            !out_classes.join("testic/Extra.class").exists(),
            "stale Extra.class must be deleted when Extra.kt is removed"
        );
        assert_eq!(
            run_java_main(&out_classes, &tc.kotlin_stdlib, &tc.java),
            "g:1:x|hello2|H|R2"
        );

        // 5. No-op IC hit must not start or ping the Kotlin daemon, must use
        // precomputed source hashes, and must still populate a fresh output dir.
        let _ = stop_daemon(&cache_root);
        assert!(
            daemon_status(&cache_root).is_none(),
            "daemon must be stopped before no-op check"
        );
        let mut precomputed = HashMap::new();
        for src in &remaining3 {
            let abs = absolutize_path(src);
            let data = fs::read(&abs).unwrap();
            precomputed.insert(abs.display().to_string(), sha256_bytes(&data));
        }
        let noop_out = proj.join("classes-noop");
        let noop = compile_incremental_with_daemon(IncrementalKotlinRequest {
            label: "ic-test",
            target_id: "ic-correctness-test",
            project_dir: &proj,
            out_classes_dir: &noop_out,
            kt_sources: &remaining3,
            flags: &flags,
            cp_hash: "cp-v1",
            flags_hash: "fl-v1",
            toolchain: &tc,
            cache_root: &cache_root,
            precomputed_hashes: Some(&precomputed),
        })
        .expect("no-op IC build");
        match noop {
            IcCompileOutcome::Compiled {
                incremental,
                compiled_files,
                timings_ms,
                ..
            } => {
                assert!(incremental, "no-op must stay incremental");
                assert!(
                    compiled_files.is_empty(),
                    "no-op must compile nothing: {compiled_files:?}"
                );
                assert_eq!(
                    timings_ms
                        .iter()
                        .find(|(k, _)| k == "daemon_ready")
                        .map(|(_, v)| *v),
                    Some(0),
                    "no-op must not wait for a daemon"
                );
            }
            _ => panic!("expected no-op Compiled outcome"),
        }
        assert!(
            daemon_status(&cache_root).is_none(),
            "no-op IC hit must not start the Kotlin daemon"
        );
        assert!(
            dir_has_class_files(&noop_out),
            "no-op must still populate the fresh output classes dir"
        );
        assert_eq!(
            run_java_main(&noop_out, &tc.kotlin_stdlib, &tc.java),
            "g:1:x|hello2|H|R2"
        );

        let _ = stop_daemon(&cache_root);
        let _ = fs::remove_dir_all(&tmp);
    }
}
