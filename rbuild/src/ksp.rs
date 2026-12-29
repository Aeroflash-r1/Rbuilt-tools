use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::cas::{daemon_token_eq, generate_daemon_token, sha256_bytes};
use crate::config::{absolutize_path, ModuleConfig, Toolchain};
use crate::resolver::resolve_dependencies_offline_for_host;
use crate::versions::{
    daemon_idle_secs, ecosystem_versions, jvm_gc_args, jvm_heap_arg_for, JvmHeapProfile,
};

#[allow(dead_code)]
pub const DEFAULT_KSP2_VERSION: &str = crate::versions::DEFAULT_KSP2_VERSION;
#[allow(dead_code)]
pub const DEFAULT_KSP2_RUNTIME_COORD: &str = crate::versions::DEFAULT_KSP2_RUNTIME_COORD;

/// Hilt KSP processor option: `AndroidEntryPointMetadata` requires the
/// `value` of `@AndroidEntryPoint` / `@HiltAndroidApp` when this is not set.
/// The Hilt Gradle plugin normally injects that value via an ASM transform;
/// rbuild instead rewrites the superclass in its post-compile bytecode stage,
/// so Hilt's KSP pass must skip the annotation-value validation.
pub const HILT_DISABLE_SUPERCLASS_VALIDATION_KEY: &str =
    "dagger.hilt.android.internal.disableAndroidSuperclassValidation";
pub const HILT_DISABLE_SUPERCLASS_VALIDATION_OPT: &str =
    "dagger.hilt.android.internal.disableAndroidSuperclassValidation=true";

/// True when the module's `ksp_deps` includes the Hilt compiler, so the
/// Hilt superclass-validation bypass option should be injected.
pub fn module_uses_hilt_ksp(module: &ModuleConfig) -> bool {
    module.ksp_deps.iter().any(|d| {
        let lower = d.trim().to_ascii_lowercase();
        lower.starts_with("com.google.dagger:hilt-compiler:")
            || lower == "com.google.dagger:hilt-compiler"
            || lower.starts_with("com.google.dagger:hilt-android-compiler:")
            || lower == "com.google.dagger:hilt-android-compiler"
    })
}

/// Builds the `-processor-options` list for KSP2: user `ksp_args` first, plus
/// Hilt's superclass-validation bypass when `hilt-compiler` is in use and the
/// user did not set that option explicitly.
fn ksp_processor_options(module: &ModuleConfig) -> Vec<String> {
    let mut opts: Vec<String> = module
        .ksp_args
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if module_uses_hilt_ksp(module)
        && !module
            .ksp_args
            .iter()
            .any(|(k, _)| k == HILT_DISABLE_SUPERCLASS_VALIDATION_KEY)
    {
        opts.push(HILT_DISABLE_SUPERCLASS_VALIDATION_OPT.to_string());
    }
    opts
}

pub struct KspOutputs {
    pub kotlin_dir: PathBuf,
    pub java_dir: PathBuf,
    pub resources_dir: PathBuf,
    pub classes_dir: PathBuf,
}

pub struct KspRequest<'a> {
    pub module: &'a ModuleConfig,
    pub project_dir: &'a Path,
    pub gen_source_roots: &'a [PathBuf],
    pub java_source_roots: &'a [PathBuf],
    pub classpath: &'a [PathBuf],
    pub out_base_dir: &'a Path,
    pub cache_root: &'a Path,
    pub toolchain: &'a Toolchain,
    pub offline: bool,
    pub use_daemon: bool,
}

const KSP_DAEMON_JAVA: &str = r#"
import com.google.devtools.ksp.impl.KotlinSymbolProcessing;
import com.google.devtools.ksp.processing.KSPConfig;
import com.google.devtools.ksp.processing.KspGradleLogger;
import com.google.devtools.ksp.processing.SymbolProcessorProvider;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import kotlin.Pair;

public class RbuildKspDaemon {
    private static final Object KSP_LOCK = new Object();

    private static boolean tokenEquals(String expected, String actual) {
        if (expected == null || actual == null) return false;
        return java.security.MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.UTF_8),
            actual.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: RbuildKspDaemon <stateFile> <fingerprint> <idleSecs>");
            System.exit(2);
        }
        Path stateFile = Paths.get(args[0]);
        String fingerprint = args[1];
        long idleMillis = Long.parseLong(args[2]) * 1000L;
        // Auth token arrives on stdin so it never appears in argv / /proc/<pid>/cmdline.
        String tokenLine = new BufferedReader(
            new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        if (tokenLine == null || tokenLine.trim().isEmpty()) {
            System.err.println("RbuildKspDaemon: missing auth token on stdin");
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
        String state = port + "\n" + pid + "\n" + token + "\n" + fingerprint + "\nproto=8\n";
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
            StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE);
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
        ThreadPoolExecutor connPool = new ThreadPoolExecutor(
            2, 8, 60L, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());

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
                        s.setSoTimeout(900_000);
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
                        } else if ("RUN".equals(cmd)) {
                            int argc = Integer.parseInt(br.readLine().trim());
                            String[] kspArgs = new String[argc];
                            for (int i = 0; i < argc; i++) {
                                kspArgs[i] = br.readLine();
                            }
                            ByteArrayOutputStream buf = new ByteArrayOutputStream();
                            int code;
                            synchronized (KSP_LOCK) {
                                PrintStream oldOut = System.out;
                                PrintStream oldErr = System.err;
                                PrintStream ps = new PrintStream(buf, true, StandardCharsets.UTF_8);
                                System.setOut(ps);
                                System.setErr(ps);
                                URLClassLoader cl = null;
                                try {
                                    Pair<com.google.devtools.ksp.processing.KSPJvmConfig, List<String>> parsed =
                                        com.google.devtools.ksp.processing.KspJvmArgParserKt.kspJvmArgParser(kspArgs);
                                    KSPConfig cfg = parsed.getFirst();
                                    List<String> procCp = parsed.getSecond();
                                    List<URL> urls = new ArrayList<>();
                                    for (String p : procCp) {
                                        urls.add(new File(p).toURI().toURL());
                                    }
                                    cl = new URLClassLoader(urls.toArray(new URL[0]));
                                    List<SymbolProcessorProvider> providers = new ArrayList<>();
                                    for (SymbolProcessorProvider p : ServiceLoader.load(SymbolProcessorProvider.class, cl)) {
                                        providers.add(p);
                                    }
                                    KspGradleLogger logger = new KspGradleLogger(3);
                                    KotlinSymbolProcessing ksp = new KotlinSymbolProcessing(cfg, providers, logger);
                                    code = ksp.execute().getCode();
                                } catch (Throwable t) {
                                    t.printStackTrace(ps);
                                    code = KotlinSymbolProcessing.ExitCode.PROCESSING_ERROR.getCode();
                                } finally {
                                    if (cl != null) {
                                        try { cl.close(); } catch (Throwable ignored) {}
                                    }
                                    ps.flush();
                                    System.setOut(oldOut);
                                    System.setErr(oldErr);
                                }
                            }
                            byte[] payload = buf.toByteArray();
                            String header = "RESULT\n" + code + "\n" + payload.length + "\n";
                            out.write(header.getBytes(StandardCharsets.UTF_8));
                            out.write(payload);
                            out.flush();
                        } else {
                            out.write("ERR\nunknown command\n".getBytes(StandardCharsets.UTF_8));
                            out.flush();
                        }
                    } catch (Throwable t) {
                        // Broken client connection: ignore.
                    } finally {
                        active.decrementAndGet();
                        lastActive.set(System.currentTimeMillis());
                    }
                };
                try {
                    connPool.execute(worker);
                } catch (RejectedExecutionException e) {
                    try { client.close(); } catch (Throwable ignored) {}
                    active.decrementAndGet();
                }
            }
        } finally {
            connPool.shutdownNow();
            try { server.close(); } catch (Throwable ignored) {}
            try { Files.deleteIfExists(stateFile); } catch (Throwable ignored) {}
        }
        // KSP's embedded IntelliJ Application creates non-daemon pooled threads,
        // so returning from main() would leave the daemon JVM alive after STOP
        // or idle timeout. Exit explicitly now that cleanup has completed.
        System.exit(0);
    }
}
"#;

#[derive(Debug, Clone)]
pub struct KspDaemonState {
    pub port: u16,
    pub pid: u64,
    pub token: String,
    pub fingerprint: String,
    pub proto_ok: bool,
}

fn daemon_dir(cache_root: &Path) -> PathBuf {
    cache_root.join("worker")
}

fn ksp_state_path(cache_root: &Path) -> PathBuf {
    daemon_dir(cache_root).join("ksp-daemon.state")
}

fn ksp_daemon_fingerprint(runtime_cp: &[String]) -> String {
    let eco = ecosystem_versions();
    let digest = sha256_bytes(
        format!(
            "ksp-daemon-v1|{}|{}",
            eco.ksp2_version,
            runtime_cp.join(":")
        )
        .as_bytes(),
    );
    digest[..16].to_string()
}

fn read_state(cache_root: &Path) -> Option<KspDaemonState> {
    let raw = fs::read_to_string(ksp_state_path(cache_root)).ok()?;
    let mut lines = raw.lines();
    let port = lines.next()?.trim().parse::<u16>().ok()?;
    let pid = lines.next()?.trim().parse::<u64>().ok()?;
    let token = lines.next()?.trim().to_string();
    let fingerprint = lines.next()?.trim().to_string();
    let proto_ok = lines.next().is_some_and(|l| l.trim() == "proto=8");
    if token.is_empty() {
        return None;
    }
    Some(KspDaemonState {
        port,
        pid,
        token,
        fingerprint,
        proto_ok,
    })
}

fn connect(port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = ("127.0.0.1", port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "no loopback address".to_string())?;
    TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())
}

/// Probes a running KSP daemon via its `PING` command.
pub fn ksp_daemon_status(cache_root: &Path) -> Option<KspDaemonState> {
    let st = read_state(cache_root)?;
    let mut stream = connect(st.port, Duration::from_millis(1000)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .write_all(format!("{}\nPING\n", st.token).as_bytes())
        .ok()?;
    stream.flush().ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    if line.trim() == "OK" {
        Some(st)
    } else {
        None
    }
}

/// Stops a running KSP daemon and removes its state file.
pub fn stop_ksp_daemon(cache_root: &Path) -> Result<bool, String> {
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
    let sp = ksp_state_path(cache_root);
    if sp.exists() {
        let _ = fs::remove_file(sp);
    }
    Ok(true)
}

fn compile_daemon(
    toolchain: &Toolchain,
    runtime_cp: &[String],
    cache_root: &Path,
) -> Result<PathBuf, String> {
    let key = sha256_bytes(
        format!(
            "ksp-daemon-class-v1|{}|{}",
            runtime_cp.join(":"),
            KSP_DAEMON_JAVA
        )
        .as_bytes(),
    );
    let dir = daemon_dir(cache_root).join(format!("ksp-{}", &key[..12]));
    if dir.join("RbuildKspDaemon.class").is_file() {
        return Ok(dir);
    }
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let src_file = dir.join("RbuildKspDaemon.java");
    fs::write(&src_file, KSP_DAEMON_JAVA)
        .map_err(|e| format!("failed to write {}: {e}", src_file.display()))?;
    let out = Command::new(&toolchain.javac)
        .arg("--release")
        .arg("11")
        .arg("-cp")
        .arg(runtime_cp.join(":"))
        .arg("-d")
        .arg(&dir)
        .arg(&src_file)
        .output()
        .map_err(|e| format!("failed to spawn javac for KSP daemon: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "failed to compile RbuildKspDaemon.java:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(dir)
}

/// Starts (or reuses) the warm KSP daemon. The daemon loads the KSP2 Analysis
/// API runtime once and reuses it across modules and builds, avoiding the
/// per-invocation JVM/classloading/JIT warmup cost.
pub fn ensure_ksp_daemon_running(
    toolchain: &Toolchain,
    cache_root: &Path,
    runtime_cp: &[String],
) -> Result<KspDaemonState, String> {
    let _start_lock = crate::lock::FileLock::acquire(
        &daemon_dir(cache_root).join("ksp-daemon.start.lock"),
        "KSP daemon startup",
        Some(Duration::from_secs(60)),
    )?;
    let fingerprint = ksp_daemon_fingerprint(runtime_cp);
    if let Some(st) = ksp_daemon_status(cache_root) {
        if st.proto_ok && st.fingerprint == fingerprint {
            return Ok(st);
        }
        let _ = stop_ksp_daemon(cache_root);
    }

    let runner_dir = compile_daemon(toolchain, runtime_cp, cache_root)?;
    let wdir = daemon_dir(cache_root);
    fs::create_dir_all(&wdir).map_err(|e| format!("failed to create {}: {e}", wdir.display()))?;
    let sp = ksp_state_path(cache_root);
    let _ = fs::remove_file(&sp);

    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(wdir.join("ksp-daemon.log"))
        .map_err(|e| format!("failed to open KSP daemon log: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("failed to clone log handle: {e}"))?;

    let token = generate_daemon_token();
    let cp = format!("{}:{}", runtime_cp.join(":"), runner_dir.display());
    let mut cmd = Command::new(&toolchain.java);
    cmd.arg("-XX:TieredStopAtLevel=1");
    cmd.arg(jvm_heap_arg_for(JvmHeapProfile::Kotlinc));
    for flag in jvm_gc_args() {
        cmd.arg(flag);
    }
    cmd.arg("-cp")
        .arg(cp)
        .arg("RbuildKspDaemon")
        .arg(&sp)
        .arg(&fingerprint)
        .arg(daemon_idle_secs().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn KSP daemon: {e}"))?;
    // Pass the auth token on stdin (never argv) and close the pipe.
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = writeln!(stdin, "{token}") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to pass auth token to KSP daemon: {e}"));
        }
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut poll_ms = 20u64;
    while Instant::now() < deadline {
        if let Some(st) = ksp_daemon_status(cache_root) {
            if daemon_token_eq(&st.token, &token) {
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
        "KSP daemon did not start within 30s (check .rbuild-cache/worker/ksp-daemon.log)"
            .to_string(),
    )
}

fn run_ksp_in_daemon(state: &KspDaemonState, args: &[String]) -> Result<(i32, String), String> {
    if args.iter().any(|a| a.contains('\n') || a.contains('\r')) {
        return Err("KSP argument contains newline".to_string());
    }
    let mut stream = connect(state.port, Duration::from_secs(2))
        .map_err(|e| format!("KSP daemon connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(900)))
        .map_err(|e| e.to_string())?;
    let mut req = String::new();
    req.push_str(&state.token);
    req.push_str("\nRUN\n");
    req.push_str(&args.len().to_string());
    req.push('\n');
    for a in args {
        req.push_str(a);
        req.push('\n');
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("KSP daemon write failed: {e}"))?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut tag = String::new();
    reader
        .read_line(&mut tag)
        .map_err(|e| format!("KSP daemon read failed: {e}"))?;
    let tag = tag.trim();
    if tag == "ERR" {
        let mut msg = String::new();
        let _ = reader.read_line(&mut msg);
        return Err(format!("KSP daemon error: {}", msg.trim()));
    }
    if tag != "RESULT" {
        return Err(format!("KSP daemon protocol error: {tag}"));
    }
    let mut code_line = String::new();
    reader
        .read_line(&mut code_line)
        .map_err(|e| format!("KSP daemon exit code read failed: {e}"))?;
    let code: i32 = code_line
        .trim()
        .parse()
        .map_err(|_| format!("invalid exit code from KSP daemon: {code_line}"))?;
    let mut len_line = String::new();
    reader
        .read_line(&mut len_line)
        .map_err(|e| format!("KSP daemon payload length read failed: {e}"))?;
    let len: usize = len_line
        .trim()
        .parse()
        .map_err(|_| format!("invalid payload length from KSP daemon: {len_line}"))?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("KSP daemon payload read failed: {e}"))?;
    Ok((code, String::from_utf8_lossy(&buf).into_owned()))
}

/// Runs official KSP2 for a module declaring `ksp_deps`, resolving both the
/// KSP2 Analysis API engine and the user's symbol processor artifacts via
/// `rbuild`'s own resolver. Uses the warm `RbuildKspDaemon` when enabled
/// (`use_daemon`), falling back to one-shot `KSPJvmMain` CLI.
pub fn run_ksp2(req: KspRequest<'_>) -> Result<KspOutputs, String> {
    let eco = ecosystem_versions();
    let runtime_lock = req.cache_root.join("ksp2-runtime.lock");
    let runtime_arts = resolve_dependencies_offline_for_host(
        &[eco.ksp2_runtime_coord()],
        &req.module.repos,
        req.cache_root,
        &runtime_lock,
        &req.toolchain.kotlinc_fingerprint,
        req.offline,
    )?;
    let proc_lock = req
        .project_dir
        .join(format!("rbuild-ksp-{}.lock", req.module.name));
    let proc_arts = resolve_dependencies_offline_for_host(
        &req.module.ksp_deps,
        &req.module.repos,
        req.cache_root,
        &proc_lock,
        &req.toolchain.kotlinc_fingerprint,
        req.offline,
    )?;

    let mut runtime_cp: Vec<String> = runtime_arts
        .iter()
        .filter(|a| a.ext == "jar")
        .map(|a| absolutize_path(&a.local_path).display().to_string())
        .collect();
    if runtime_cp.is_empty() {
        return Err("KSP2 runtime resolved no JARs".to_string());
    }
    runtime_cp.push(
        absolutize_path(&req.toolchain.kotlin_stdlib)
            .display()
            .to_string(),
    );
    if let Some(lib_dir) = req.toolchain.kotlin_stdlib.parent() {
        let ann = lib_dir.join("annotations-13.0.jar");
        if ann.is_file() {
            runtime_cp.push(absolutize_path(&ann).display().to_string());
        }
    }
    let proc_cp: Vec<String> = proc_arts
        .iter()
        .filter(|a| a.ext == "jar")
        .map(|a| absolutize_path(&a.local_path).display().to_string())
        .collect();
    if proc_cp.is_empty() {
        return Err(format!(
            "module '{}' ksp_deps resolved no processor JARs",
            req.module.name
        ));
    }

    // KSP resolves generated-file paths relative to the project base dir, so every
    // path handed to it must share the same (absolute) root even when the user
    // invoked rbuild with a relative project path like `rbuild build samples/app`.
    let out_base_dir = absolutize_path(req.out_base_dir);
    let project_base_dir = absolutize_path(req.project_dir);
    let kotlin_dir = out_base_dir.join("kotlin");
    let java_dir = out_base_dir.join("java");
    let resources_dir = out_base_dir.join("resources");
    let classes_dir = out_base_dir.join("classes");
    let caches_dir = out_base_dir.join("caches");
    for d in [
        &kotlin_dir,
        &java_dir,
        &resources_dir,
        &classes_dir,
        &caches_dir,
    ] {
        fs::create_dir_all(d).map_err(|e| format!("failed to create {}: {e}", d.display()))?;
    }

    let mut source_roots: Vec<String> = Vec::new();
    if req.module.kotlin_dir.is_dir() {
        source_roots.push(
            absolutize_path(&req.module.kotlin_dir)
                .display()
                .to_string(),
        );
    }
    if req.module.java_dir != req.module.kotlin_dir && req.module.java_dir.is_dir() {
        source_roots.push(absolutize_path(&req.module.java_dir).display().to_string());
    }
    for r in req.gen_source_roots {
        if r.is_dir() {
            source_roots.push(absolutize_path(r).display().to_string());
        }
    }

    let java_roots: Vec<String> = req
        .java_source_roots
        .iter()
        .filter(|d| d.is_dir())
        .map(|d| absolutize_path(d).display().to_string())
        .collect();

    let libs: Vec<String> = req
        .classpath
        .iter()
        .map(|p| absolutize_path(p).display().to_string())
        .collect();

    let mut ksp_args: Vec<String> = vec![
        format!("-module-name={}", req.module.name),
        format!("-jvm-target={}", req.module.effective_jvm_target()),
        format!("-language-version={}", eco.ksp_language_version),
        format!("-api-version={}", eco.ksp_api_version),
        format!("-source-roots={}", source_roots.join(":")),
        format!("-libraries={}", libs.join(":")),
        format!("-project-base-dir={}", project_base_dir.display()),
        format!("-output-base-dir={}", out_base_dir.display()),
        format!("-caches-dir={}", caches_dir.display()),
        format!("-class-output-dir={}", classes_dir.display()),
        format!("-kotlin-output-dir={}", kotlin_dir.display()),
        format!("-java-output-dir={}", java_dir.display()),
        format!("-resource-output-dir={}", resources_dir.display()),
        "-incremental=false".to_string(),
    ];
    if !java_roots.is_empty() {
        ksp_args.push(format!("-java-source-roots={}", java_roots.join(":")));
    }
    if let Some(jdk_home) = req
        .toolchain
        .javac
        .parent()
        .and_then(|p| p.parent())
        .filter(|p| p.is_dir())
    {
        ksp_args.push(format!("-jdk-home={}", absolutize_path(jdk_home).display()));
    }
    let opts = ksp_processor_options(req.module);
    if !opts.is_empty() {
        ksp_args.push(format!("-processor-options={}", opts.join(":")));
    }
    // Positional argument: colon-separated processor classpath.
    ksp_args.push(proc_cp.join(":"));

    // Prefer the warm KSP daemon (keeps the KSP2 Analysis API runtime loaded
    // across modules and builds); fall back to a one-shot KSP2 CLI JVM.
    if req.use_daemon {
        match ensure_ksp_daemon_running(req.toolchain, req.cache_root, &runtime_cp) {
            Ok(state) => match run_ksp_in_daemon(&state, &ksp_args) {
                Ok((0, _)) => {
                    return Ok(KspOutputs {
                        kotlin_dir,
                        java_dir,
                        resources_dir,
                        classes_dir,
                    });
                }
                Ok((code, output)) => {
                    return Err(format!(
                        "[ksp2 :{}] exited with code {code}\nstdout:\n{output}\nstderr:\n",
                        req.module.name
                    ));
                }
                Err(e) => {
                    eprintln!("warning: KSP daemon request failed ({e}); falling back to KSP2 CLI");
                }
            },
            Err(e) => {
                eprintln!("warning: KSP daemon unavailable ({e}); falling back to KSP2 CLI");
            }
        }
        // Clear any partial outputs before the fallback run.
        for d in [&kotlin_dir, &java_dir, &resources_dir, &classes_dir] {
            let _ = fs::remove_dir_all(d);
            fs::create_dir_all(d).map_err(|e| format!("failed to create {}: {e}", d.display()))?;
        }
    }

    let mut cmd = Command::new(&req.toolchain.java);
    cmd.arg("-XX:TieredStopAtLevel=1")
        .arg(jvm_heap_arg_for(JvmHeapProfile::Kotlinc))
        .arg("-cp")
        .arg(runtime_cp.join(":"))
        .arg("com.google.devtools.ksp.cmdline.KSPJvmMain")
        .args(&ksp_args);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn KSP2 ({}): {e}", eco.ksp2_version))?;
    if !out.status.success() {
        return Err(format!(
            "[ksp2 :{}] exited with {}\nstdout:\n{}\nstderr:\n{}",
            req.module.name,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    Ok(KspOutputs {
        kotlin_dir,
        java_dir,
        resources_dir,
        classes_dir,
    })
}

/// Computes a deterministic hash input representing KSP2 version + processor coordinates + options.
pub fn ksp_cache_tag(module: &ModuleConfig) -> String {
    let eco = ecosystem_versions();
    let mut s = format!(
        "ksp2={}|lang={}|api={}|jvm={}\0",
        eco.ksp2_version,
        eco.ksp_language_version,
        eco.ksp_api_version,
        module.effective_jvm_target()
    );
    for d in &module.ksp_deps {
        s.push_str(d);
        s.push('\n');
    }
    for (k, v) in &module.ksp_args {
        s.push_str(&format!("{k}={v}\n"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppTarget, ModuleKind};

    #[test]
    fn daemon_protocol_roundtrip_and_newline_rejection() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || -> Result<Vec<String>, String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
            let mut lines = Vec::new();
            for _ in 0..5 {
                let mut line = String::new();
                reader.read_line(&mut line).map_err(|e| e.to_string())?;
                lines.push(line.trim().to_string());
            }
            stream
                .write_all(b"RESULT\n0\n5\nhello")
                .map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
            Ok(lines)
        });
        let state = KspDaemonState {
            port,
            pid: 1,
            token: "tok".to_string(),
            fingerprint: "fp".to_string(),
            proto_ok: true,
        };
        let (code, out) = run_ksp_in_daemon(&state, &["-a=1".to_string(), "-b=2".to_string()])
            .expect("daemon run");
        assert_eq!(code, 0);
        assert_eq!(out, "hello");
        let lines = server.join().expect("join").expect("server");
        assert_eq!(lines, vec!["tok", "RUN", "2", "-a=1", "-b=2"]);
        // Arguments containing newlines are rejected before connecting.
        let err = run_ksp_in_daemon(&state, &["bad\narg".to_string()]).expect_err("newline");
        assert!(err.contains("newline"), "{err}");
    }

    #[test]
    fn daemon_state_helpers_handle_missing_and_malformed_files() {
        let base = std::env::temp_dir().join(format!(
            "rbuild_ksp_daemon_state_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        assert!(ksp_daemon_status(&base).is_none());
        assert!(!stop_ksp_daemon(&base).expect("stop on missing state"));
        fs::create_dir_all(base.join("worker")).unwrap();
        // Malformed / incomplete state files are ignored, never trusted.
        fs::write(base.join("worker/ksp-daemon.state"), "not-a-port\n").unwrap();
        assert!(ksp_daemon_status(&base).is_none());
        fs::write(
            base.join("worker/ksp-daemon.state"),
            "1\n2\n\nfp\nproto=8\n",
        )
        .unwrap();
        assert!(ksp_daemon_status(&base).is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn daemon_fingerprint_tracks_runtime_classpath() {
        let a = ksp_daemon_fingerprint(&["/a.jar".to_string(), "/b.jar".to_string()]);
        let b = ksp_daemon_fingerprint(&["/a.jar".to_string(), "/b.jar".to_string()]);
        let c = ksp_daemon_fingerprint(&["/a.jar".to_string(), "/c.jar".to_string()]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn cache_tag_includes_version_deps_and_args() {
        let m = ModuleConfig {
            name: "app".to_string(),
            kind: ModuleKind::App,
            target: AppTarget::Phone,
            package: "dev.rbuild.app".to_string(),
            namespace: "dev.rbuild.app".to_string(),
            min_sdk: 24,
            target_sdk: 37,
            compile_sdk: None,
            build_tools: None,
            jvm_target: None,
            version_code: 1,
            version_name: "1.0".to_string(),
            compose: false,
            serialization: false,
            parcelize: false,
            view_binding: false,
            compiler_plugins: vec![],
            plugin_args: vec![],
            google_services: false,
            google_services_json: None,
            pre_build: vec![],
            post_build: vec![],
            bytecode_transforms: vec![],
            deps: vec![],
            external_deps: vec![],
            debug_external_deps: vec![],
            release_external_deps: vec![],
            exclude: vec![],
            proguard_files: vec![],
            packaging_excludes: vec![],
            ksp_deps: vec!["androidx.room:room-compiler:2.7.0".to_string()],
            ksp_args: vec![("room.schemaLocation".to_string(), "schemas".to_string())],
            repos: vec![],
            manifest: PathBuf::from("AndroidManifest.xml"),
            res_dir: PathBuf::from("res"),
            kotlin_dir: PathBuf::from("kotlin"),
            java_dir: PathBuf::from("java"),
            assets_dir: PathBuf::from("assets"),
            jni_libs_dir: PathBuf::from("jniLibs"),
            c_dir: PathBuf::from("cpp"),
            rust_dir: PathBuf::from("rust"),
            native_lib: "native-lib".to_string(),
            abis: vec!["arm64-v8a".to_string()],
            page_align_16k: true,
            c_stl: crate::config::CppStl::Static,
        };
        let tag = ksp_cache_tag(&m);
        assert!(tag.contains("ksp2=2.3.16"));
        assert!(tag.contains("room-compiler:2.7.0"));
        assert!(tag.contains("room.schemaLocation=schemas"));
        // Non-Hilt modules get no Hilt option injected.
        assert_eq!(
            ksp_processor_options(&m),
            vec!["room.schemaLocation=schemas".to_string()]
        );

        // Hilt modules automatically get the superclass-validation bypass option.
        let mut hm = m.clone();
        hm.ksp_deps = vec!["com.google.dagger:hilt-compiler:2.61".to_string()];
        hm.ksp_args = vec![];
        assert!(module_uses_hilt_ksp(&hm));
        assert_eq!(
            ksp_processor_options(&hm),
            vec![HILT_DISABLE_SUPERCLASS_VALIDATION_OPT.to_string()]
        );
        // Explicit user option wins (no duplicate injected).
        hm.ksp_args = vec![(
            HILT_DISABLE_SUPERCLASS_VALIDATION_KEY.to_string(),
            "false".to_string(),
        )];
        assert_eq!(
            ksp_processor_options(&hm),
            vec![format!("{HILT_DISABLE_SUPERCLASS_VALIDATION_KEY}=false")]
        );
        // Old artifact name is also recognized; non-Hilt koordinates are not.
        hm.ksp_deps = vec!["com.google.dagger:hilt-android-compiler:2.51".to_string()];
        hm.ksp_args = vec![];
        assert_eq!(
            ksp_processor_options(&hm),
            vec![HILT_DISABLE_SUPERCLASS_VALIDATION_OPT.to_string()]
        );
    }
}
