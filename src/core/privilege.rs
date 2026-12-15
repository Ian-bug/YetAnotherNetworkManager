use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use zeroize::Zeroizing;

pub const DEFAULT_TTL: Duration = Duration::from_secs(300);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeError {
    AuthRequired,
    AuthFailed(String),
    CommandFailed { code: i32, stderr: String },
    Io(String),
}

impl fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthRequired => write!(f, "sudo authentication required"),
            Self::AuthFailed(msg) => {
                if msg.trim().is_empty() {
                    write!(f, "sudo authentication failed")
                } else {
                    write!(f, "sudo authentication failed: {}", msg.trim())
                }
            }
            Self::CommandFailed { code, stderr } => {
                write!(
                    f,
                    "privileged command failed (exit {code}): {}",
                    stderr.trim()
                )
            }
            Self::Io(msg) => write!(f, "privilege I/O error: {msg}"),
        }
    }
}

impl std::error::Error for PrivilegeError {}

pub fn is_polkit_desktop_available() -> bool {
    let ssh = std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
    let gui =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    !ssh && gui && Path::new("/usr/bin/pkexec").exists()
}

pub trait PrivilegedRunner: Send + Sync {
    fn is_root(&self) -> bool;
    fn run_direct<'a>(
        &'a self,
        program: &'a str,
        args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>>;
    fn run_sudo<'a>(
        &'a self,
        password: &'a str,
        program: &'a str,
        args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>>;
    fn run_pkexec<'a>(
        &'a self,
        _program: &'a str,
        _args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
        Box::pin(async { Err(PrivilegeError::AuthRequired) })
    }
}

#[derive(Debug, Default)]
pub struct SudoRunner;

impl SudoRunner {
    fn classify_sudo_failure(code: i32, stderr: String) -> PrivilegeError {
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("incorrect password")
            || lower.contains("try again")
            || lower.contains("authentication failure")
            || lower.contains("password is required")
        {
            PrivilegeError::AuthFailed(stderr)
        } else {
            PrivilegeError::CommandFailed { code, stderr }
        }
    }

    fn classify_pkexec_failure(code: i32, stderr: String) -> PrivilegeError {
        if code == 126 || code == 127 {
            PrivilegeError::AuthFailed(stderr)
        } else {
            PrivilegeError::CommandFailed { code, stderr }
        }
    }
}

impl PrivilegedRunner for SudoRunner {
    fn is_root(&self) -> bool {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut fields = rest.split_whitespace();
                // Real, Effective, Saved, Fs UIDs — index 1 is effective UID
                if let Some(euid) = fields.nth(1) {
                    return euid == "0";
                }
            }
        }
        false
    }

    fn run_direct<'a>(
        &'a self,
        program: &'a str,
        args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
        Box::pin(async move {
            let out = Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await
                .map_err(|e| PrivilegeError::Io(e.to_string()))?;

            let code = out.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            if out.status.success() {
                Ok(CommandOutput {
                    status_code: code,
                    stdout,
                    stderr,
                })
            } else {
                Err(PrivilegeError::CommandFailed { code, stderr })
            }
        })
    }

    fn run_sudo<'a>(
        &'a self,
        password: &'a str,
        program: &'a str,
        args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
        Box::pin(async move {
            let mut child = Command::new("sudo")
                .args(["-S", "-k", "-p", "", "--", program])
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| PrivilegeError::Io(e.to_string()))?;

            if let Some(mut stdin) = child.stdin.take() {
                let mut line = Zeroizing::new(String::with_capacity(password.len() + 1));
                line.push_str(password);
                line.push('\n');
                let _ = stdin.write_all(line.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }

            let out = child
                .wait_with_output()
                .await
                .map_err(|e| PrivilegeError::Io(e.to_string()))?;

            let code = out.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            if out.status.success() {
                Ok(CommandOutput {
                    status_code: code,
                    stdout,
                    stderr,
                })
            } else {
                Err(Self::classify_sudo_failure(code, stderr))
            }
        })
    }

    fn run_pkexec<'a>(
        &'a self,
        program: &'a str,
        args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
        Box::pin(async move {
            let out = Command::new("pkexec")
                .arg(program)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await
                .map_err(|e| PrivilegeError::Io(e.to_string()))?;

            let code = out.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            if out.status.success() {
                Ok(CommandOutput {
                    status_code: code,
                    stdout,
                    stderr,
                })
            } else {
                Err(Self::classify_pkexec_failure(code, stderr))
            }
        })
    }
}

struct CachedSecret {
    password: Zeroizing<String>,
    expires_at: Instant,
    generation: u64,
}

#[derive(Default)]
struct CacheState {
    secret: Option<CachedSecret>,
    next_generation: u64,
}

pub struct PrivilegeManager {
    cache: Arc<Mutex<CacheState>>,
    ttl: Duration,
    runner: Arc<dyn PrivilegedRunner>,
    allow_polkit_fallback: bool,
}

impl PrivilegeManager {
    pub fn new(ttl: Duration) -> Self {
        Self::with_runner(ttl, Arc::new(SudoRunner))
    }

    pub fn with_runner(ttl: Duration, runner: Arc<dyn PrivilegedRunner>) -> Self {
        Self {
            cache: Arc::new(Mutex::new(CacheState::default())),
            ttl,
            runner,
            allow_polkit_fallback: false,
        }
    }

    pub fn with_polkit_fallback(mut self, enabled: bool) -> Self {
        self.allow_polkit_fallback = enabled;
        self
    }

    pub fn is_root(&self) -> bool {
        self.runner.is_root()
    }

    pub fn cache_password(&self, password: Zeroizing<String>) {
        let generation = {
            let mut guard = self.cache.lock().unwrap();
            guard.next_generation = guard.next_generation.wrapping_add(1);
            let gen_id = guard.next_generation;
            guard.secret = Some(CachedSecret {
                password,
                expires_at: Instant::now() + self.ttl,
                generation: gen_id,
            });
            gen_id
        };

        // Actively zeroize cached password as soon as TTL expires, even if idle.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let cache_ref = Arc::clone(&self.cache);
            let ttl = self.ttl;
            handle.spawn(async move {
                tokio::time::sleep(ttl).await;
                let mut guard = cache_ref.lock().unwrap();
                if let Some(entry) = &guard.secret
                    && entry.generation == generation
                {
                    guard.secret.take();
                }
            });
        }
    }

    pub fn clear_cache(&self) {
        let mut guard = self.cache.lock().unwrap();
        let _dropped = guard.secret.take();
    }

    pub fn remaining_ttl(&self) -> Option<Duration> {
        let mut guard = self.cache.lock().unwrap();
        let now = Instant::now();
        if let Some(entry) = &guard.secret {
            if entry.expires_at > now {
                return Some(entry.expires_at - now);
            }
            let _expired = guard.secret.take();
        }
        None
    }

    pub fn has_valid_cache(&self) -> bool {
        self.remaining_ttl().is_some()
    }

    fn get_cached_password(&self) -> Option<Zeroizing<String>> {
        let mut guard = self.cache.lock().unwrap();
        let now = Instant::now();
        if let Some(entry) = &guard.secret {
            if entry.expires_at > now {
                return Some(entry.password.clone());
            }
            let _expired = guard.secret.take();
        }
        None
    }

    pub async fn verify_and_cache(
        &self,
        password: Zeroizing<String>,
    ) -> Result<(), PrivilegeError> {
        if self.runner.is_root() {
            return Ok(());
        }
        match self.runner.run_sudo(&password, "true", &[]).await {
            Ok(_) => {
                self.cache_password(password);
                Ok(())
            }
            Err(PrivilegeError::AuthFailed(msg)) => Err(PrivilegeError::AuthFailed(msg)),
            Err(PrivilegeError::CommandFailed { stderr, .. }) => {
                Err(PrivilegeError::AuthFailed(stderr))
            }
            Err(e) => Err(e),
        }
    }

    pub async fn execute(
        &self,
        program: &str,
        args: &[&str],
    ) -> Result<CommandOutput, PrivilegeError> {
        if self.runner.is_root() {
            return self.runner.run_direct(program, args).await;
        }
        if let Some(pw) = self.get_cached_password() {
            let res = self.runner.run_sudo(&pw, program, args).await;
            if matches!(res, Err(PrivilegeError::AuthFailed(_))) {
                self.clear_cache();
            }
            return res;
        }
        if self.allow_polkit_fallback {
            return self.runner.run_pkexec(program, args).await;
        }
        Err(PrivilegeError::AuthRequired)
    }

    pub async fn write_root_file_atomic(
        &self,
        dest: &Path,
        content: &str,
    ) -> Result<(), PrivilegeError> {
        let dest_str = dest
            .to_str()
            .ok_or_else(|| PrivilegeError::Io("non-UTF-8 destination path".into()))?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path =
            std::env::temp_dir().join(format!("yanm-{}-{nonce}.tmp", std::process::id()));
        let tmp_str = tmp_path
            .to_str()
            .ok_or_else(|| PrivilegeError::Io("non-UTF-8 temp path".into()))?
            .to_string();

        std::fs::write(&tmp_path, content.as_bytes())
            .map_err(|e| PrivilegeError::Io(e.to_string()))?;

        struct TempCleanup(std::path::PathBuf);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = TempCleanup(tmp_path);

        self.execute(
            "sh",
            &[
                "-c",
                r#"install -m 0644 -o root -g root "$1" "$2.yanm.tmp" && mv -f "$2.yanm.tmp" "$2""#,
                "_",
                &tmp_str,
                dest_str,
            ],
        )
        .await?;
        Ok(())
    }
}

impl Drop for PrivilegeManager {
    fn drop(&mut self) {
        self.clear_cache();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockPrivilegedRunner {
        root: bool,
        expected_password: String,
        direct_calls: AtomicUsize,
        sudo_calls: AtomicUsize,
        pkexec_calls: AtomicUsize,
    }

    impl MockPrivilegedRunner {
        fn new(root: bool, expected_password: &str) -> Self {
            Self {
                root,
                expected_password: expected_password.to_string(),
                direct_calls: AtomicUsize::new(0),
                sudo_calls: AtomicUsize::new(0),
                pkexec_calls: AtomicUsize::new(0),
            }
        }
    }

    impl PrivilegedRunner for MockPrivilegedRunner {
        fn is_root(&self) -> bool {
            self.root
        }

        fn run_direct<'a>(
            &'a self,
            program: &'a str,
            _args: &'a [&'a str],
        ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
            self.direct_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!("direct:{program}"),
                    stderr: String::new(),
                })
            })
        }

        fn run_sudo<'a>(
            &'a self,
            password: &'a str,
            program: &'a str,
            _args: &'a [&'a str],
        ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
            self.sudo_calls.fetch_add(1, Ordering::SeqCst);
            let ok = password == self.expected_password;
            Box::pin(async move {
                if ok {
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: format!("sudo:{program}"),
                        stderr: String::new(),
                    })
                } else {
                    Err(PrivilegeError::AuthFailed("Sorry, try again.".into()))
                }
            })
        }

        fn run_pkexec<'a>(
            &'a self,
            program: &'a str,
            _args: &'a [&'a str],
        ) -> BoxFuture<'a, Result<CommandOutput, PrivilegeError>> {
            self.pkexec_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!("pkexec:{program}"),
                    stderr: String::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn verify_and_cache_validates_password_and_executes() {
        let runner = Arc::new(MockPrivilegedRunner::new(false, "hunter2"));
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());

        assert!(matches!(
            pm.execute("sysctl", &["-w", "net.ipv4.tcp_congestion_control=bbr"])
                .await,
            Err(PrivilegeError::AuthRequired)
        ));

        assert!(matches!(
            pm.verify_and_cache(Zeroizing::new("wrong".into())).await,
            Err(PrivilegeError::AuthFailed(_))
        ));
        assert!(!pm.has_valid_cache());

        pm.verify_and_cache(Zeroizing::new("hunter2".into()))
            .await
            .unwrap();
        assert!(pm.has_valid_cache());

        let out = pm
            .execute("sysctl", &["-n", "net.ipv4.ip_forward"])
            .await
            .unwrap();
        assert_eq!(out.stdout, "sudo:sysctl");
        assert_eq!(runner.sudo_calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn ttl_expiry_and_auth_failure_clear_cache() {
        let runner = Arc::new(MockPrivilegedRunner::new(false, "pass1"));
        let pm = PrivilegeManager::with_runner(Duration::from_millis(45), runner);

        pm.cache_password(Zeroizing::new("pass1".into()));
        assert!(pm.has_valid_cache());

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!pm.has_valid_cache());
        assert!(matches!(
            pm.execute("true", &[]).await,
            Err(PrivilegeError::AuthRequired)
        ));

        // Wrong cached password clears cache immediately when AuthFailed returns
        pm.cache_password(Zeroizing::new("stale".into()));
        assert!(matches!(
            pm.execute("true", &[]).await,
            Err(PrivilegeError::AuthFailed(_))
        ));
        assert!(!pm.has_valid_cache());
    }

    #[tokio::test]
    async fn root_mode_runs_direct_without_sudo() {
        let runner = Arc::new(MockPrivilegedRunner::new(true, "ignored"));
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());

        let out = pm.execute("sysctl", &["-a"]).await.unwrap();
        assert_eq!(out.stdout, "direct:sysctl");
        assert_eq!(runner.direct_calls.load(Ordering::SeqCst), 1);
        assert_eq!(runner.sudo_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn drop_clears_cached_secret() {
        let runner = Arc::new(MockPrivilegedRunner::new(false, "pw"));
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner);
        pm.cache_password(Zeroizing::new("pw".into()));
        let cache_handle = Arc::clone(&pm.cache);
        assert!(cache_handle.lock().unwrap().secret.is_some());
        drop(pm);
        assert!(cache_handle.lock().unwrap().secret.is_none());
    }

    #[tokio::test]
    async fn polkit_fallback_runs_only_when_enabled() {
        let runner = Arc::new(MockPrivilegedRunner::new(false, "pw"));
        let pm_off = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());
        assert!(matches!(
            pm_off.execute("sysctl", &["-a"]).await,
            Err(PrivilegeError::AuthRequired)
        ));
        assert_eq!(runner.pkexec_calls.load(Ordering::SeqCst), 0);

        let pm_on = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone())
            .with_polkit_fallback(true);
        let out = pm_on.execute("sysctl", &["-a"]).await.unwrap();
        assert_eq!(out.stdout, "pkexec:sysctl");
        assert_eq!(runner.pkexec_calls.load(Ordering::SeqCst), 1);

        assert!(matches!(
            SudoRunner::classify_pkexec_failure(126, "dismissed".into()),
            PrivilegeError::AuthFailed(_)
        ));
        assert!(matches!(
            SudoRunner::classify_pkexec_failure(127, "no agent".into()),
            PrivilegeError::AuthFailed(_)
        ));
    }
}
