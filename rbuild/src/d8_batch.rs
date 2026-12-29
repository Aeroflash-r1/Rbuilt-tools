use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cas::{sha256_bytes, Sha256};
use crate::config::{absolutize_path, BuildType, Toolchain};
use crate::versions::{
    cpu_worker_count, daemon_idle_secs, jvm_gc_args, jvm_heap_arg_for, JvmHeapProfile,
};

/// Max total compressed JAR bytes packed into a single batched D8 call (keeps 6 GB RAM safe).
pub const D8_MAX_BATCH_BYTES: u64 = 4 * 1024 * 1024;
/// Max number of small JARs packed into a single batched D8 call.
pub const D8_MAX_BATCH_JARS: usize = 16;
/// JARs at or above this compressed size stay isolated in their own 1-JAR batch for cache reuse.
pub const D8_ISOLATED_JAR_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct D8JarItem {
    pub jar_path: PathBuf,
    pub jar_sha: String,
    pub size_bytes: u64,
}

pub struct D8BatchJob {
    pub jar_paths: Vec<PathBuf>,
    pub out_dir: PathBuf,
}

/// Deterministically sorts JARs by SHA-256 (then path) and bin-packs small JARs into
/// size- and count-bounded batches while keeping oversized JARs isolated in single-JAR batches.
pub fn plan_d8_batches(
    items: &[D8JarItem],
    max_batch_bytes: u64,
    max_batch_jars: usize,
    isolated_jar_bytes: u64,
) -> Vec<Vec<D8JarItem>> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut sorted = items.to_vec();
    sorted.sort_by(|a, b| {
        a.jar_sha
            .cmp(&b.jar_sha)
            .then_with(|| a.jar_path.cmp(&b.jar_path))
    });

    let cap_jars = max_batch_jars.max(1);
    let mut batches: Vec<Vec<D8JarItem>> = Vec::new();
    let mut cur: Vec<D8JarItem> = Vec::new();
    let mut cur_bytes: u64 = 0;

    for item in sorted {
        if item.size_bytes >= isolated_jar_bytes {
            batches.push(vec![item]);
            continue;
        }
        let would_exceed_bytes =
            !cur.is_empty() && cur_bytes.saturating_add(item.size_bytes) > max_batch_bytes;
        let would_exceed_count = !cur.is_empty() && cur.len() >= cap_jars;
        if would_exceed_bytes || would_exceed_count {
            batches.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(item.size_bytes);
        cur.push(item);
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    batches
}

/// Computes the CAS cache key for a single-JAR or multi-JAR D8 batch.
/// Single-JAR batches preserve the `jar-dex-v1` key format so existing cached JAR DEXes stay valid.
pub fn d8_batch_cache_key(
    build_tools_version: &str,
    build_type: BuildType,
    min_sdk: u32,
    items: &[D8JarItem],
) -> String {
    let mut shas: Vec<&str> = items.iter().map(|i| i.jar_sha.as_str()).collect();
    shas.sort_unstable();
    let mut h = Sha256::new();
    if shas.len() == 1 {
        h.update(b"stage=jar-dex-v1\0");
        h.update(build_tools_version.as_bytes());
        h.update(build_type.as_str().as_bytes());
        h.update(&min_sdk.to_le_bytes());
        h.update(shas[0].as_bytes());
    } else {
        h.update(b"stage=jar-dex-batch-v1\0");
        h.update(build_tools_version.as_bytes());
        h.update(build_type.as_str().as_bytes());
        h.update(&min_sdk.to_le_bytes());
        for sha in shas {
            h.update(sha.as_bytes());
            h.update(b"\0");
        }
    }
    h.finish_hex()
}

const D8_DAEMON_JAVA: &str = r#"
import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import com.android.tools.r8.CompilationMode;
import com.android.tools.r8.D8;
import com.android.tools.r8.D8Command;
import com.android.tools.r8.OutputMode;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class RbuildD8Daemon {
    private static final Object REQUEST_LOCK = new Object();

    private static boolean tokenEquals(String expected, String actual) {
        if (expected == null || actual == null) return false;
        return java.security.MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.UTF_8),
            actual.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: RbuildD8Daemon <stateFile> <btVersion> <threads> <idleSecs>");
            System.exit(2);
        }
        Path stateFile = Paths.get(args[0]);
        String btVersion = args[1];
        int threads = Math.max(1, Integer.parseInt(args[2]));
        long idleMillis = Long.parseLong(args[3]) * 1000L;
        // Auth token arrives on stdin so it never appears in argv / /proc/<pid>/cmdline.
        String tokenLine = new BufferedReader(
            new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        if (tokenLine == null || tokenLine.trim().isEmpty()) {
            System.err.println("RbuildD8Daemon: missing auth token on stdin");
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
        Files.writeString(stateTmp, port + "\n" + pid + "\n" + token + "\n" + btVersion + "\nproto=7\n", StandardCharsets.UTF_8,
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

        ExecutorService pool = Executors.newFixedThreadPool(threads);
        // Reusable bounded pool instead of a new Thread per connection;
        // synchronous hand-off keeps PING responsive while a batch runs.
        ThreadPoolExecutor connPool = new ThreadPoolExecutor(
            2, 32, 60L, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
        AtomicBoolean running = new AtomicBoolean(true);
        AtomicLong lastActive = new AtomicLong(System.currentTimeMillis());
        AtomicInteger active = new AtomicInteger(0);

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
                            sendResp(out, 1, "unauthorized");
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
                        } else if ("BATCH".equals(cmd)) {
                            // Read and parse the whole request before taking REQUEST_LOCK so
                            // socket I/O never blocks other daemon requests.
                            int minApi = Integer.parseInt(br.readLine().trim());
                            CompilationMode mode = "debug".equals(br.readLine().trim())
                                ? CompilationMode.DEBUG : CompilationMode.RELEASE;
                            Path jobsFile = Paths.get(br.readLine().trim());
                            String androidJarLine = br.readLine();
                            Path androidJar = (androidJarLine == null || androidJarLine.trim().isEmpty())
                                ? null : Paths.get(androidJarLine.trim());
                            synchronized (REQUEST_LOCK) {
                                String err = runBatch(pool, jobsFile, minApi, mode, androidJar, out);
                                sendResp(out, err == null ? 0 : 1, err == null ? "" : err);
                            }
                        } else if ("DEX".equals(cmd) || "DEX_CLASSES".equals(cmd)) {
                            boolean perClass = "DEX_CLASSES".equals(cmd);
                            int minApi = Integer.parseInt(br.readLine().trim());
                            CompilationMode mode = "debug".equals(br.readLine().trim())
                                ? CompilationMode.DEBUG : CompilationMode.RELEASE;
                            boolean intermediate = "1".equals(br.readLine().trim());
                            Path outDir = Paths.get(br.readLine().trim());
                            int libCount = Integer.parseInt(br.readLine().trim());
                            List<Path> libs = new ArrayList<>(libCount);
                            for (int i = 0; i < libCount; i++) {
                                libs.add(Paths.get(br.readLine()));
                            }
                            int cpCount = Integer.parseInt(br.readLine().trim());
                            List<Path> classpath = new ArrayList<>(cpCount);
                            for (int i = 0; i < cpCount; i++) {
                                classpath.add(Paths.get(br.readLine()));
                            }
                            int count = Integer.parseInt(br.readLine().trim());
                            List<Path> inputs = new ArrayList<>(count);
                            for (int i = 0; i < count; i++) {
                                inputs.add(Paths.get(br.readLine()));
                            }
                            synchronized (REQUEST_LOCK) {
                                try {
                                    Files.createDirectories(outDir);
                                    D8Command.Builder b = D8Command.builder()
                                        .addProgramFiles(inputs)
                                        .setMinApiLevel(minApi)
                                        .setMode(mode)
                                        .setIntermediate(perClass || intermediate)
                                        .setOutput(
                                            outDir,
                                            perClass ? OutputMode.DexFilePerClassFile : OutputMode.DexIndexed
                                        );
                                    if (!libs.isEmpty()) {
                                        b.addLibraryFiles(libs);
                                    }
                                    if (!classpath.isEmpty()) {
                                        b.addClasspathFiles(classpath);
                                    }
                                    D8.run(b.build(), pool);
                                    sendResp(out, 0, "");
                                } catch (Throwable t) {
                                    sendResp(out, 1, t.toString());
                                }
                            }
                        } else if ("SIGN".equals(cmd)) {
                            File inApk = new File(br.readLine().trim());
                            File outApk = new File(br.readLine().trim());
                            File ksFile = new File(br.readLine().trim());
                            char[] storePass = br.readLine().toCharArray();
                            String alias = br.readLine().trim();
                            char[] keyPass = br.readLine().toCharArray();
                            int minSdk = Integer.parseInt(br.readLine().trim());
                            try {
                                signApk(inApk, outApk, ksFile, storePass, alias, keyPass, minSdk);
                                sendResp(out, 0, "signed");
                            } catch (Throwable t) {
                                sendResp(out, 1, t.toString());
                            } finally {
                                Arrays.fill(storePass, '\0');
                                Arrays.fill(keyPass, '\0');
                            }
                        } else if ("VERIFY".equals(cmd)) {
                            File apk = new File(br.readLine().trim());
                            try {
                                String report = verifyApk(apk);
                                sendResp(out, report.startsWith("Verifies\n") ? 0 : 1, report);
                            } catch (Throwable t) {
                                sendResp(out, 1, t.toString());
                            }
                        } else {
                            sendResp(out, 1, "unknown command: " + cmd);
                        }
                    } catch (Throwable t) {
                        System.err.println("d8 daemon request error: " + t);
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
            pool.shutdownNow();
            server.close();
            try {
                Files.deleteIfExists(stateFile);
            } catch (Throwable ignored) {}
        }
    }

    private static void signApk(
        File inApk, File outApk, File ksFile, char[] storePass, String alias, char[] keyPass, int minSdk
    ) throws Exception {
        KeyStore ks = KeyStore.getInstance(ksFile, storePass);
        PrivateKey key = (PrivateKey) ks.getKey(alias, keyPass);
        Certificate[] chain = ks.getCertificateChain(alias);
        if (key == null || chain == null || chain.length == 0) {
            throw new IllegalStateException("alias '" + alias + "' missing key or cert chain");
        }
        List<X509Certificate> certs = new ArrayList<>(chain.length);
        for (Certificate c : chain) {
            certs.add((X509Certificate) c);
        }
        ApkSigner.SignerConfig signer = new ApkSigner.SignerConfig.Builder(alias, key, certs).build();
        ApkSigner.Builder builder = new ApkSigner.Builder(Collections.singletonList(signer))
            .setInputApk(inApk)
            .setOutputApk(outApk)
            .setMinSdkVersion(minSdk)
            .setV1SigningEnabled(minSdk < 24)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .setAlignmentPreserved(true);
        builder.build().sign();
    }

    private static String verifyApk(File apk) throws Exception {
        ApkVerifier.Result res = new ApkVerifier.Builder(apk).build().verify();
        StringBuilder sb = new StringBuilder();
        if (res.isVerified()) {
            sb.append("Verifies\n");
        } else {
            sb.append("DOES NOT VERIFY\n");
            for (Object err : res.getErrors()) {
                sb.append("ERROR: ").append(err).append('\n');
            }
        }
        sb.append("Verified using v2 scheme (APK Signature Scheme v2): ")
            .append(res.isVerifiedUsingV2Scheme()).append('\n');
        sb.append("Verified using v3 scheme (APK Signature Scheme v3): ")
            .append(res.isVerifiedUsingV3Scheme()).append('\n');
        List<X509Certificate> signers = res.getSignerCertificates();
        if (!signers.isEmpty()) {
            String schemeLabel = res.isVerifiedUsingV3Scheme()
                ? "V3.0"
                : (res.isVerifiedUsingV2Scheme() ? "V2.0" : "V1.0");
            sb.append(schemeLabel).append(" Signer: certificate DN: ")
                .append(signers.get(0).getSubjectX500Principal().getName()).append('\n');
        }
        return sb.toString();
    }

    private static void sendResp(OutputStream out, int code, String msg) throws Exception {
        byte[] payload = msg.getBytes(StandardCharsets.UTF_8);
        String hdr = "RESULT\n" + code + "\n" + payload.length + "\n";
        out.write(hdr.getBytes(StandardCharsets.UTF_8));
        out.write(payload);
        out.flush();
    }

    private static String runBatch(
        ExecutorService pool, Path jobsFile, int minApi, CompilationMode mode, Path androidJar,
        OutputStream out
    ) throws Exception {
        List<String> lines = Files.readAllLines(jobsFile, StandardCharsets.UTF_8);
        List<List<Path>> jobInputs = new ArrayList<>();
        List<Path> jobOutDirs = new ArrayList<>();
        for (String line : lines) {
            if (line.isEmpty()) continue;
            String[] parts = line.split("\t");
            if (parts.length < 2) continue;
            Path outDir = Paths.get(parts[0]);
            List<Path> jars = new ArrayList<>(parts.length - 1);
            for (int i = 1; i < parts.length; i++) {
                if (!parts[i].isEmpty()) {
                    jars.add(Paths.get(parts[i]));
                }
            }
            if (!jars.isEmpty()) {
                jobOutDirs.add(outDir);
                jobInputs.add(jars);
            }
        }
        if (jobInputs.isEmpty()) return null;
        int totalJars = 0;
        for (List<Path> jars : jobInputs) {
            totalJars += jars.size();
        }
        final int totalJarCount = totalJars;
        AtomicInteger doneJars = new AtomicInteger(0);
        AtomicInteger failures = new AtomicInteger(0);
        StringBuilder errs = new StringBuilder();
        List<Future<?>> futures = new ArrayList<>(jobInputs.size());
        for (int i = 0; i < jobInputs.size(); i++) {
            final int idx = i;
            final List<Path> jarPaths = jobInputs.get(i);
            final Path outDir = jobOutDirs.get(i);
            futures.add(pool.submit(() -> {
                try {
                    Files.createDirectories(outDir);
                    D8Command.Builder cmdBuilder = D8Command.builder()
                        .addProgramFiles(jarPaths)
                        .setMinApiLevel(minApi)
                        .setMode(mode)
                        .setIntermediate(true)
                        .setOutput(outDir, OutputMode.DexIndexed);
                    if (androidJar != null) {
                        cmdBuilder.addLibraryFiles(Collections.singletonList(androidJar));
                    }
                    D8.run(cmdBuilder.build());
                } catch (Throwable t) {
                    failures.incrementAndGet();
                    synchronized (errs) {
                        errs.append("batch[").append(idx).append("] (")
                            .append(jarPaths.size()).append(" jars) failed: ")
                            .append(t.getMessage()).append('\n');
                    }
                } finally {
                    int done = doneJars.addAndGet(jarPaths.size());
                    try {
                        byte[] line = ("PROGRESS " + done + " " + totalJarCount + "\n")
                            .getBytes(StandardCharsets.UTF_8);
                        synchronized (out) {
                            out.write(line);
                            out.flush();
                        }
                    } catch (Throwable ignored) {}
                }
            }));
        }
        for (Future<?> f : futures) {
            f.get();
        }
        return failures.get() > 0 ? errs.toString() : null;
    }
}
"#;

#[derive(Debug, Clone)]
pub struct D8DaemonState {
    pub port: u16,
    pub pid: u64,
    pub token: String,
    pub build_tools_version: String,
    pub proto_ok: bool,
}

fn daemon_dir(cache_root: &Path) -> PathBuf {
    cache_root.join("worker")
}

fn state_path(cache_root: &Path) -> PathBuf {
    daemon_dir(cache_root).join("d8-daemon.state")
}

fn read_state(cache_root: &Path) -> Option<D8DaemonState> {
    let raw = fs::read_to_string(state_path(cache_root)).ok()?;
    let mut lines = raw.lines();
    let port = lines.next()?.trim().parse::<u16>().ok()?;
    let pid = lines.next()?.trim().parse::<u64>().ok()?;
    let token = lines.next()?.trim().to_string();
    let build_tools_version = lines.next()?.trim().to_string();
    let proto_ok = lines.next().is_some_and(|l| l.trim() == "proto=7");
    if token.is_empty() {
        return None;
    }
    Some(D8DaemonState {
        port,
        pid,
        token,
        build_tools_version,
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

fn ensure_compiled_daemon(
    toolchain: &Toolchain,
    d8_jar: &Path,
    apksigner_jar: &Path,
    cache_root: &Path,
) -> Result<PathBuf, String> {
    let key = sha256_bytes(
        format!(
            "d8-apksig-daemon-v7|{}|{}",
            toolchain.build_tools_version, D8_DAEMON_JAVA
        )
        .as_bytes(),
    );
    let worker_dir = daemon_dir(cache_root).join(format!("d8s-{}", &key[..12]));
    let class_file = worker_dir.join("RbuildD8Daemon.class");
    if class_file.is_file() {
        return Ok(worker_dir);
    }
    fs::create_dir_all(&worker_dir)
        .map_err(|e| format!("failed to create {}: {e}", worker_dir.display()))?;
    let src_file = worker_dir.join("RbuildD8Daemon.java");
    fs::write(&src_file, D8_DAEMON_JAVA)
        .map_err(|e| format!("failed to write {}: {e}", src_file.display()))?;

    let cp = format!("{}:{}", d8_jar.display(), apksigner_jar.display());
    let out = Command::new(&toolchain.javac)
        .arg("--release")
        .arg("11")
        .arg("-cp")
        .arg(&cp)
        .arg("-d")
        .arg(&worker_dir)
        .arg(&src_file)
        .output()
        .map_err(|e| format!("failed to spawn javac for D8/Sign daemon: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "failed to compile RbuildD8Daemon.java:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(worker_dir)
}

fn connect(port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = ("127.0.0.1", port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "no loopback address".to_string())?;
    TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())
}

pub fn d8_daemon_status(cache_root: &Path) -> Option<D8DaemonState> {
    let st = read_state(cache_root)?;
    let mut stream = connect(st.port, Duration::from_millis(1000)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .write_all(format!("{}\nPING\n", st.token).as_bytes())
        .ok()?;
    stream.flush().ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    (line.trim() == "OK").then_some(st)
}

pub fn stop_d8_daemon(cache_root: &Path) -> Result<bool, String> {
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

pub fn ensure_d8_daemon_running(
    toolchain: &Toolchain,
    cache_root: &Path,
) -> Result<D8DaemonState, String> {
    let _start_lock = crate::lock::FileLock::acquire(
        &daemon_dir(cache_root).join("d8-daemon.start.lock"),
        "D8 daemon startup",
        Some(Duration::from_secs(30)),
    )?;
    if let Some(st) = d8_daemon_status(cache_root) {
        if st.proto_ok && st.build_tools_version == toolchain.build_tools_version {
            return Ok(st);
        }
        let _ = stop_d8_daemon(cache_root);
    }

    let d8_jar = toolchain
        .d8_jar
        .as_ref()
        .ok_or_else(|| "build-tools lib/d8.jar not found".to_string())?;
    let apksigner_jar = toolchain
        .apksigner_jar
        .as_ref()
        .ok_or_else(|| "build-tools lib/apksigner.jar not found".to_string())?;
    let runner_dir = ensure_compiled_daemon(toolchain, d8_jar, apksigner_jar, cache_root)?;
    let wdir = daemon_dir(cache_root);
    fs::create_dir_all(&wdir).map_err(|e| format!("failed to create {}: {e}", wdir.display()))?;

    let sp = state_path(cache_root);
    let _ = fs::remove_file(&sp);

    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(wdir.join("d8-daemon.log"))
        .map_err(|e| format!("failed to open D8 daemon log: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("failed to clone log handle: {e}"))?;

    let threads = cpu_worker_count(8);
    let token = generate_token();
    let cp = format!(
        "{}:{}:{}",
        d8_jar.display(),
        apksigner_jar.display(),
        runner_dir.display()
    );
    let mut cmd = Command::new(&toolchain.java);
    cmd.arg(jvm_heap_arg_for(JvmHeapProfile::D8));
    for flag in jvm_gc_args() {
        cmd.arg(flag);
    }
    let mut child = cmd
        .arg("-cp")
        .arg(&cp)
        .arg("RbuildD8Daemon")
        .arg(&sp)
        .arg(&toolchain.build_tools_version)
        .arg(threads.to_string())
        .arg(daemon_idle_secs().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("failed to spawn D8/Sign daemon: {e}"))?;
    // Pass the auth token on stdin (never argv) and close the pipe.
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = writeln!(stdin, "{token}") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to pass auth token to D8/Sign daemon: {e}"));
        }
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    // Poll fast at first (the state file is usually written within a few ms),
    // backing off up to 80 ms to avoid busy-waking.
    let mut poll_ms = 20u64;
    while Instant::now() < deadline {
        if let Some(st) = d8_daemon_status(cache_root) {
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
    Err("D8 daemon did not start within 15s (check .rbuild-cache/worker/d8-daemon.log)".to_string())
}

fn send_daemon_request(state: &D8DaemonState, payload: &str) -> Result<String, String> {
    send_daemon_request_with_progress(state, payload, None)
}

fn send_daemon_request_with_progress(
    state: &D8DaemonState,
    payload: &str,
    progress: Option<&(dyn Fn(usize, usize) + Sync)>,
) -> Result<String, String> {
    let mut stream = connect(state.port, Duration::from_secs(2))
        .map_err(|e| format!("D8 daemon connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("D8 daemon write failed: {e}"))?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut tag = String::new();
    loop {
        tag.clear();
        reader
            .read_line(&mut tag)
            .map_err(|e| format!("D8 daemon read failed: {e}"))?;
        let trimmed = tag.trim();
        if let Some(rest) = trimmed.strip_prefix("PROGRESS ") {
            let mut parts = rest.split_whitespace();
            let done: usize = parts.next().and_then(|v| v.parse().ok()).ok_or_else(|| {
                format!("D8 daemon protocol error: bad progress line '{trimmed}'")
            })?;
            let total: usize = parts.next().and_then(|v| v.parse().ok()).ok_or_else(|| {
                format!("D8 daemon protocol error: bad progress line '{trimmed}'")
            })?;
            if let Some(cb) = progress {
                cb(done, total);
            }
            continue;
        }
        if trimmed == "RESULT" {
            break;
        }
        return Err(format!("D8 daemon protocol error: {trimmed}"));
    }
    let mut code_line = String::new();
    reader
        .read_line(&mut code_line)
        .map_err(|e| format!("D8 daemon code read failed: {e}"))?;
    let code: i32 = code_line.trim().parse().unwrap_or(1);

    let mut len_line = String::new();
    reader
        .read_line(&mut len_line)
        .map_err(|e| format!("D8 daemon length read failed: {e}"))?;
    let len: usize = len_line.trim().parse().unwrap_or(0);
    let mut buf = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("D8 daemon payload read failed: {e}"))?;
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if code != 0 {
        return Err(format!("d8/sign daemon failed:\n{text}"));
    }
    Ok(text)
}

/// Dexes all uncached library JARs in parallel inside the warm `RbuildD8Daemon` JVM.
#[allow(clippy::too_many_arguments)]
pub fn run_d8_batch(
    jobs: &[D8BatchJob],
    min_sdk: u32,
    build_type: BuildType,
    toolchain: &Toolchain,
    cache_root: &Path,
    work_dir: &Path,
    use_daemon: bool,
    progress: Option<&(dyn Fn(usize, usize) + Sync)>,
) -> Result<bool, String> {
    if jobs.is_empty() {
        return Ok(false);
    }

    if use_daemon && toolchain.d8_jar.is_some() && toolchain.apksigner_jar.is_some() {
        let abs_work_dir = absolutize_path(work_dir);
        let abs_cache_root = absolutize_path(cache_root);
        fs::create_dir_all(&abs_work_dir)
            .map_err(|e| format!("failed to create {}: {e}", abs_work_dir.display()))?;
        let jobs_file = abs_work_dir.join("d8-batch-jobs.tsv");
        let mut tsv = String::new();
        for job in jobs {
            if job.jar_paths.is_empty() {
                continue;
            }
            tsv.push_str(&absolutize_path(&job.out_dir).display().to_string());
            for jar in &job.jar_paths {
                tsv.push('\t');
                tsv.push_str(&absolutize_path(jar).display().to_string());
            }
            tsv.push('\n');
        }
        fs::write(&jobs_file, tsv)
            .map_err(|e| format!("failed to write {}: {e}", jobs_file.display()))?;

        match ensure_d8_daemon_running(toolchain, &abs_cache_root) {
            Ok(state) => {
                let abs_android_jar = absolutize_path(&toolchain.android_jar);
                let req = format!(
                    "{}\nBATCH\n{}\n{}\n{}\n{}\n",
                    state.token,
                    min_sdk,
                    build_type.as_str(),
                    jobs_file.display(),
                    abs_android_jar.display()
                );
                match send_daemon_request_with_progress(&state, &req, progress) {
                    Ok(_) => return Ok(true),
                    Err(err) => {
                        eprintln!(
                            "warning: D8 daemon batch failed ({err}); falling back to d8 CLI"
                        );
                    }
                }
            }
            Err(err) => {
                eprintln!("warning: D8 daemon unavailable ({err}); falling back to d8 CLI");
            }
        }
    }

    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let workers = jobs.len().min(cpu_worker_count(4));
    let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let abort = std::sync::atomic::AtomicBool::new(false);
    let total_jars: usize = jobs.iter().map(|j| j.jar_paths.len()).sum();
    let done_jars = std::sync::atomic::AtomicUsize::new(0);
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if abort.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= jobs.len() {
                    break;
                }
                let job = &jobs[idx];
                if job.jar_paths.is_empty() {
                    continue;
                }
                if let Err(err) = run_d8_single_cli(
                    &job.jar_paths,
                    std::slice::from_ref(&toolchain.android_jar),
                    &[],
                    &job.out_dir,
                    min_sdk,
                    build_type,
                    true,
                    false,
                    toolchain,
                ) {
                    if let Ok(mut g) = first_err.lock() {
                        if g.is_none() {
                            *g = Some(err);
                        }
                    }
                    abort.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                let done = done_jars
                    .fetch_add(job.jar_paths.len(), std::sync::atomic::Ordering::Relaxed)
                    + job.jar_paths.len();
                if let Some(cb) = progress {
                    cb(done, total_jars);
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    Ok(false)
}

pub struct D8DexRequest<'a> {
    pub inputs: &'a [PathBuf],
    pub libs: &'a [PathBuf],
    pub classpath: &'a [PathBuf],
    pub out_dir: &'a Path,
    pub min_sdk: u32,
    pub build_type: BuildType,
    pub intermediate: bool,
    pub toolchain: &'a Toolchain,
    pub cache_root: &'a Path,
    pub use_daemon: bool,
}

/// Runs a single `d8` invocation (app classes or dex merge) inside the warm `RbuildD8Daemon` JVM.
pub fn run_d8_dex(req_cfg: D8DexRequest<'_>) -> Result<bool, String> {
    run_d8_dex_inner(req_cfg, false)
}

/// Dexes only the supplied changed `.class` files into per-class intermediate `.dex` files
/// (`OutputMode.DexFilePerClassFile`) inside the warm `RbuildD8Daemon` JVM (or CLI fallback).
pub fn run_d8_classes_incremental(req_cfg: D8DexRequest<'_>) -> Result<bool, String> {
    if req_cfg.inputs.is_empty() {
        return Ok(false);
    }
    run_d8_dex_inner(req_cfg, true)
}

fn run_d8_dex_inner(req_cfg: D8DexRequest<'_>, per_class: bool) -> Result<bool, String> {
    let daemon_cmd = if per_class { "DEX_CLASSES" } else { "DEX" };
    let intermediate = per_class || req_cfg.intermediate;
    if req_cfg.use_daemon
        && req_cfg.toolchain.d8_jar.is_some()
        && req_cfg.toolchain.apksigner_jar.is_some()
    {
        let abs_cache_root = absolutize_path(req_cfg.cache_root);
        let abs_out_dir = absolutize_path(req_cfg.out_dir);
        match ensure_d8_daemon_running(req_cfg.toolchain, &abs_cache_root) {
            Ok(state) => {
                let mut req = format!(
                    "{}\n{daemon_cmd}\n{}\n{}\n{}\n{}\n{}\n",
                    state.token,
                    req_cfg.min_sdk,
                    req_cfg.build_type.as_str(),
                    if intermediate { "1" } else { "0" },
                    abs_out_dir.display(),
                    req_cfg.libs.len(),
                );
                for p in req_cfg.libs {
                    req.push_str(&absolutize_path(p).display().to_string());
                    req.push('\n');
                }
                req.push_str(&format!("{}\n", req_cfg.classpath.len()));
                for p in req_cfg.classpath {
                    req.push_str(&absolutize_path(p).display().to_string());
                    req.push('\n');
                }
                req.push_str(&format!("{}\n", req_cfg.inputs.len()));
                for p in req_cfg.inputs {
                    req.push_str(&absolutize_path(p).display().to_string());
                    req.push('\n');
                }
                match send_daemon_request(&state, &req) {
                    Ok(_) => return Ok(true),
                    Err(err) => {
                        eprintln!(
                            "warning: D8 daemon request failed ({err}); falling back to d8 CLI"
                        );
                    }
                }
            }
            Err(err) => {
                eprintln!("warning: D8 daemon unavailable ({err}); falling back to d8 CLI");
            }
        }
    }
    run_d8_single_cli(
        req_cfg.inputs,
        req_cfg.libs,
        req_cfg.classpath,
        req_cfg.out_dir,
        req_cfg.min_sdk,
        req_cfg.build_type,
        intermediate,
        per_class,
        req_cfg.toolchain,
    )?;
    Ok(false)
}

pub struct WarmSignRequest<'a> {
    pub in_apk: &'a Path,
    pub out_apk: &'a Path,
    pub store_file: &'a Path,
    pub store_password: &'a str,
    pub key_alias: &'a str,
    pub key_password: &'a str,
    pub min_sdk: u32,
    pub toolchain: &'a Toolchain,
    pub cache_root: &'a Path,
    pub use_daemon: bool,
}

/// Signs an aligned APK in-process inside the warm `RbuildD8Daemon` JVM using `com.android.apksig.ApkSigner`.
/// Returns `Ok(true)` if signed in-process, or `Ok(false)` to fall back to `apksigner` CLI.
pub fn run_warm_sign(req_cfg: WarmSignRequest<'_>) -> Result<bool, String> {
    if !req_cfg.use_daemon
        || req_cfg.toolchain.d8_jar.is_none()
        || req_cfg.toolchain.apksigner_jar.is_none()
    {
        return Ok(false);
    }
    let abs_cache_root = absolutize_path(req_cfg.cache_root);
    let state = match ensure_d8_daemon_running(req_cfg.toolchain, &abs_cache_root) {
        Ok(state) => state,
        Err(err) => {
            eprintln!("warning: D8/sign daemon unavailable ({err}); falling back to apksigner CLI");
            return Ok(false);
        }
    };
    let req = format!(
        "{}\nSIGN\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        state.token,
        absolutize_path(req_cfg.in_apk).display(),
        absolutize_path(req_cfg.out_apk).display(),
        absolutize_path(req_cfg.store_file).display(),
        req_cfg.store_password,
        req_cfg.key_alias,
        req_cfg.key_password,
        req_cfg.min_sdk
    );
    match send_daemon_request(&state, &req) {
        Ok(_) => Ok(true),
        Err(err) => {
            eprintln!("warning: D8/sign daemon SIGN failed ({err}); falling back to apksigner CLI");
            // Remove any partial output so the CLI fallback writes a clean file.
            let _ = fs::remove_file(req_cfg.out_apk);
            Ok(false)
        }
    }
}

/// Verifies an APK signature in-process inside the warm `RbuildD8Daemon` JVM.
/// Returns `Ok(Some(report))` if verified in-process, or `Ok(None)` to fall back to `apksigner` CLI.
pub fn run_warm_verify(
    apk: &Path,
    toolchain: &Toolchain,
    cache_root: &Path,
    use_daemon: bool,
) -> Result<Option<String>, String> {
    if !use_daemon || toolchain.d8_jar.is_none() || toolchain.apksigner_jar.is_none() {
        return Ok(None);
    }
    let abs_cache_root = absolutize_path(cache_root);
    let state = match ensure_d8_daemon_running(toolchain, &abs_cache_root) {
        Ok(state) => state,
        Err(err) => {
            eprintln!("warning: D8/sign daemon unavailable ({err}); falling back to apksigner CLI");
            return Ok(None);
        }
    };
    let req = format!(
        "{}\nVERIFY\n{}\n",
        state.token,
        absolutize_path(apk).display()
    );
    match send_daemon_request(&state, &req) {
        Ok(report) => Ok(Some(report)),
        Err(err) => {
            eprintln!(
                "warning: D8/sign daemon VERIFY failed ({err}); falling back to apksigner CLI"
            );
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_d8_single_cli(
    inputs: &[PathBuf],
    libs: &[PathBuf],
    classpath: &[PathBuf],
    out_dir: &Path,
    min_sdk: u32,
    build_type: BuildType,
    intermediate: bool,
    per_class: bool,
    toolchain: &Toolchain,
) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {} failed: {e}", out_dir.display()))?;
    let mut cmd = Command::new(&toolchain.d8);
    match build_type {
        BuildType::Debug => {
            cmd.arg("--debug");
        }
        BuildType::Release => {
            cmd.arg("--release");
        }
    }
    if intermediate || per_class {
        cmd.arg("--intermediate");
    }
    if per_class {
        cmd.arg("--file-per-class-file");
    }
    cmd.arg("--min-api")
        .arg(min_sdk.to_string())
        .arg("--output")
        .arg(out_dir);
    for l in libs {
        cmd.arg("--lib").arg(l);
    }
    for cp in classpath {
        cmd.arg("--classpath").arg(cp);
    }
    for p in inputs {
        cmd.arg(p);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn d8: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "[d8] exited with {}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    /// Fake D8/apksigner daemon that answers PING but fails every real command,
    /// simulating an upstream D8/apksigner API break at request time.
    struct FailingDaemon {
        port: u16,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<thread::JoinHandle<usize>>,
    }

    impl FailingDaemon {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake daemon");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_flag = stop.clone();
            let handle = thread::spawn(move || {
                let mut real_requests = 0usize;
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut writer = match stream.try_clone() {
                                Ok(s) => s,
                                Err(_) => continue,
                            };
                            let mut reader = BufReader::new(stream);
                            let mut token_line = String::new();
                            if reader.read_line(&mut token_line).unwrap_or(0) == 0 {
                                continue;
                            }
                            let mut cmd = String::new();
                            if reader.read_line(&mut cmd).unwrap_or(0) == 0 {
                                continue;
                            }
                            if cmd.trim() == "PING" {
                                let _ = writer
                                    .write_all(format!("OK\n{}\n", std::process::id()).as_bytes());
                                let _ = writer.flush();
                                continue;
                            }
                            real_requests += 1;
                            // Drain whatever is already buffered, then reply with a
                            // daemon-side failure (non-zero result code).
                            let _ = reader
                                .get_ref()
                                .set_read_timeout(Some(Duration::from_millis(50)));
                            let mut line = String::new();
                            let _ = reader.read_line(&mut line);
                            let body = "simulated upstream API breakage";
                            let resp = format!("RESULT\n1\n{}\n{}", body.len(), body);
                            let _ = writer.write_all(resp.as_bytes());
                            let _ = writer.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
                real_requests
            });
            Self {
                port,
                stop,
                handle: Some(handle),
            }
        }

        fn wait(mut self) -> usize {
            self.stop.store(true, Ordering::Relaxed);
            self.handle
                .take()
                .map(|h| h.join().unwrap_or(0))
                .unwrap_or(0)
        }
    }

    fn write_fake_state(cache_root: &Path, port: u16, token: &str, bt: &str) {
        let dir = cache_root.join("worker");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("d8-daemon.state"),
            format!("{port}\n{}\n{token}\n{bt}\nproto=7\n", std::process::id()),
        )
        .unwrap();
    }

    fn write_executable(path: &Path, content: &str) {
        fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn fallback_toolchain(base: &Path) -> Toolchain {
        Toolchain {
            sdk_root: base.join("sdk"),
            build_tools_version: "36.0.0".to_string(),
            build_tools_dir: base.join("sdk/build-tools/36.0.0"),
            platform_name: "android-36".to_string(),
            android_jar: base.join("sdk/platforms/android-36/android.jar"),
            aapt2: PathBuf::from("/bin/false"),
            d8: base.join("fake-d8.sh"),
            d8_jar: Some(base.join("d8.jar")),
            zipalign: PathBuf::from("/bin/false"),
            apksigner: base.join("fake-apksigner.sh"),
            apksigner_jar: Some(base.join("apksigner.jar")),
            java: PathBuf::from("/bin/false"),
            javac: PathBuf::from("/bin/false"),
            jar: PathBuf::from("/bin/false"),
            jarsigner: PathBuf::from("/bin/false"),
            keytool: PathBuf::from("/bin/false"),
            kotlinc: PathBuf::from("/bin/false"),
            kotlin_stdlib: PathBuf::from("/bin/false"),
            kotlin_compiler_jar: None,
            compose_plugin: None,
            serialization_plugin: None,
            compiler_plugins: std::collections::BTreeMap::new(),
            kotlinc_fingerprint: "fp-test".to_string(),
            ndk_dir: None,
        }
    }

    #[test]
    fn d8_dex_daemon_failure_falls_back_to_cli() {
        let base =
            std::env::temp_dir().join(format!("rbuild_d8_fallback_dex_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let args_log = base.join("d8-args.log");
        write_executable(
            &base.join("fake-d8.sh"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                args_log.display()
            ),
        );
        let tc = fallback_toolchain(&base);
        let cache_root = base.join("cache");
        let daemon = FailingDaemon::start();
        write_fake_state(&cache_root, daemon.port, "tok", &tc.build_tools_version);
        let input = base.join("A.class");
        fs::write(&input, b"class").unwrap();
        let out_dir = base.join("out");

        let used = run_d8_dex_inner(
            D8DexRequest {
                inputs: &[input],
                libs: &[],
                classpath: &[],
                out_dir: &out_dir,
                min_sdk: 24,
                build_type: BuildType::Debug,
                intermediate: false,
                toolchain: &tc,
                cache_root: &cache_root,
                use_daemon: true,
            },
            false,
        )
        .expect("daemon failure must fall back to d8 CLI");
        assert!(!used, "CLI fallback must report daemon not used");
        let logged = fs::read_to_string(&args_log).expect("fake d8 must have been invoked");
        assert!(logged.contains("--min-api"));
        assert!(logged.contains("A.class"));
        assert_eq!(daemon.wait(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn d8_batch_daemon_failure_falls_back_to_cli() {
        let base =
            std::env::temp_dir().join(format!("rbuild_d8_fallback_batch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let args_log = base.join("d8-args.log");
        write_executable(
            &base.join("fake-d8.sh"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nexit 0\n",
                args_log.display()
            ),
        );
        let tc = fallback_toolchain(&base);
        let cache_root = base.join("cache");
        let daemon = FailingDaemon::start();
        write_fake_state(&cache_root, daemon.port, "tok", &tc.build_tools_version);
        let lib_jar = base.join("lib.jar");
        fs::write(&lib_jar, b"jar").unwrap();
        let job_out = base.join("job-out");
        let jobs = vec![D8BatchJob {
            jar_paths: vec![lib_jar.clone()],
            out_dir: job_out.clone(),
        }];

        let used = run_d8_batch(
            &jobs,
            24,
            BuildType::Debug,
            &tc,
            &cache_root,
            &base.join("work"),
            true,
            None,
        )
        .expect("batch daemon failure must fall back to d8 CLI");
        assert!(!used, "CLI fallback must report daemon not used");
        let logged = fs::read_to_string(&args_log).expect("fake d8 must have been invoked");
        assert!(logged.contains("lib.jar"), "{logged}");
        assert_eq!(daemon.wait(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn warm_sign_and_verify_daemon_failures_fall_back() {
        let base =
            std::env::temp_dir().join(format!("rbuild_d8_fallback_sign_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let tc = fallback_toolchain(&base);
        let cache_root = base.join("cache");
        let daemon = FailingDaemon::start();
        write_fake_state(&cache_root, daemon.port, "tok", &tc.build_tools_version);

        let in_apk = base.join("in.apk");
        let out_apk = base.join("out.apk");
        fs::write(&in_apk, b"apk").unwrap();
        fs::write(&out_apk, b"partial-daemon-output").unwrap();
        let signed = run_warm_sign(WarmSignRequest {
            in_apk: &in_apk,
            out_apk: &out_apk,
            store_file: &base.join("ks.jks"),
            store_password: "pass",
            key_alias: "alias",
            key_password: "pass",
            min_sdk: 24,
            toolchain: &tc,
            cache_root: &cache_root,
            use_daemon: true,
        })
        .expect("sign daemon failure must return Ok(false)");
        assert!(!signed, "must fall back to apksigner CLI");
        assert!(
            !out_apk.exists(),
            "partial daemon output must be removed before CLI fallback"
        );

        let verified = run_warm_verify(&in_apk, &tc, &cache_root, true)
            .expect("verify daemon failure must return Ok(None)");
        assert!(verified.is_none(), "must fall back to apksigner verify CLI");
        assert_eq!(daemon.wait(), 2);
        let _ = fs::remove_dir_all(&base);
    }

    fn jar(name: &str, sha: &str, size_bytes: u64) -> D8JarItem {
        D8JarItem {
            jar_path: PathBuf::from(name),
            jar_sha: sha.to_string(),
            size_bytes,
        }
    }

    #[test]
    fn bin_packs_small_jars_deterministically_and_isolates_large_jars() {
        let a = jar("a.jar", "3333", 400);
        let b = jar("b.jar", "1111", 400);
        let c = jar("c.jar", "2222", 400);
        let big = jar("big.jar", "1500", 2000);

        let p1 = plan_d8_batches(
            &[a.clone(), big.clone(), c.clone(), b.clone()],
            1000,
            10,
            1500,
        );
        let p2 = plan_d8_batches(&[b, c, big, a], 1000, 10, 1500);
        assert_eq!(p1, p2);
        // Sorted by sha: 1111 (400), 1500 (big -> isolated), 2222 (400), 3333 (400)
        assert_eq!(p1.len(), 3);
        assert_eq!(p1[0].len(), 1);
        assert_eq!(p1[0][0].jar_sha, "1500");
        assert_eq!(
            p1[1].iter().map(|j| j.jar_sha.as_str()).collect::<Vec<_>>(),
            vec!["1111", "2222"]
        );
        assert_eq!(
            p1[2].iter().map(|j| j.jar_sha.as_str()).collect::<Vec<_>>(),
            vec!["3333"]
        );
    }

    #[test]
    fn respects_max_jars_per_batch() {
        let items: Vec<D8JarItem> = (0..5)
            .map(|i| jar(&format!("{i}.jar"), &format!("sha{i:02}"), 10))
            .collect();
        let batches = plan_d8_batches(&items, 10_000, 2, 10_000);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].len(), 2);
        assert_eq!(batches[1].len(), 2);
        assert_eq!(batches[2].len(), 1);
    }

    #[test]
    fn batch_cache_key_changes_when_any_member_changes() {
        let a = jar("a.jar", "aaaa", 100);
        let b = jar("b.jar", "bbbb", 100);
        let b2 = jar("b.jar", "bbbc", 100);
        let k1 = d8_batch_cache_key("36.0.0", BuildType::Debug, 24, &[a.clone(), b.clone()]);
        let k1_reordered = d8_batch_cache_key("36.0.0", BuildType::Debug, 24, &[b, a.clone()]);
        let k2 = d8_batch_cache_key("36.0.0", BuildType::Debug, 24, &[a, b2]);
        assert_eq!(k1, k1_reordered);
        assert_ne!(k1, k2);
    }
}
