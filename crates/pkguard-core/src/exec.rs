use crate::child_env::{self, CommandEnv};
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// The only injection seam in the core: everything that spawns a subprocess
/// (package-manager audits, git) goes through this trait.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Run `argv` in `cwd` with the environment `child_env` builds for `env`:
    /// never the whole inherited one.
    async fn run_with_env(
        &self,
        argv: &[String],
        env: &CommandEnv,
        cwd: &Path,
    ) -> std::io::Result<CommandOutput>;

    async fn run(&self, argv: &[String], cwd: &Path) -> std::io::Result<CommandOutput> {
        self.run_with_env(argv, &CommandEnv::default(), cwd).await
    }

    /// Preflight check: is this binary invocable? Missing binaries become a
    /// `pm.missing-binary` info finding rather than a failed audit.
    fn which(&self, binary: &str) -> bool;
}

pub struct TokioRunner;

/// The variables the user's own npm config refers to, such as a registry token.
fn user_npmrc_variables() -> Vec<String> {
    let path = ["npm_config_userconfig", "NPM_CONFIG_USERCONFIG"]
        .iter()
        .find_map(std::env::var_os)
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".npmrc")));
    path.and_then(|path| std::fs::read_to_string(path).ok())
        .map_or_else(Vec::new, |raw| child_env::npmrc_variables(&raw))
}

#[async_trait]
impl CommandRunner for TokioRunner {
    async fn run_with_env(
        &self,
        argv: &[String],
        env: &CommandEnv,
        cwd: &Path,
    ) -> std::io::Result<CommandOutput> {
        let (program, rest) = argv
            .split_first()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty argv"))?;
        let output = tokio::process::Command::new(program)
            .args(rest)
            .env_clear()
            .envs(child_env::build(
                &std::env::vars_os().collect::<Vec<_>>(),
                &user_npmrc_variables(),
                env,
            ))
            .current_dir(cwd)
            .stdin(Stdio::null())
            .output()
            .await?;
        Ok(CommandOutput {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn which(&self, binary: &str) -> bool {
        let Some(paths) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&paths).any(|dir| dir.join(binary).is_file())
    }
}

/// Test double: replays canned output keyed by argv.
///
/// Unknown argv errors like a missing binary would. Call history is shared
/// across clones so a scan can take ownership while the test still inspects
/// `run` calls.
#[derive(Clone, Default)]
pub struct CannedRunner {
    responses: Arc<Mutex<HashMap<Vec<String>, CommandOutput>>>,
    calls: Arc<Mutex<Vec<Vec<String>>>>,
    envs: Arc<Mutex<Vec<CommandEnv>>>,
    dirs: Arc<Mutex<Vec<PathBuf>>>,
}

impl CannedRunner {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the output to replay for `argv`.
    ///
    /// # Panics
    ///
    /// Panics if the response map is poisoned by another thread panicking
    /// while holding the lock.
    #[must_use]
    pub fn with(self, argv: &[&str], output: CommandOutput) -> Self {
        self.responses.lock().unwrap().insert(
            argv.iter().map(std::string::ToString::to_string).collect(),
            output,
        );
        self
    }

    /// Every argv `run` was called with, in order.
    ///
    /// # Panics
    ///
    /// Panics if the call log is poisoned by another thread panicking while
    /// holding the lock.
    #[must_use]
    pub fn run_calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }

    /// Where each `run_calls` entry ran, in the same order.
    ///
    /// # Panics
    ///
    /// Panics if the call log is poisoned by another thread panicking while
    /// holding the lock.
    #[must_use]
    pub fn run_dirs(&self) -> Vec<PathBuf> {
        self.dirs.lock().unwrap().clone()
    }

    /// The environment asked for with each `run_calls` entry, in the same order.
    ///
    /// # Panics
    ///
    /// Panics if the call log is poisoned by another thread panicking while
    /// holding the lock.
    #[must_use]
    pub fn run_envs(&self) -> Vec<CommandEnv> {
        self.envs.lock().unwrap().clone()
    }
}

#[async_trait]
impl CommandRunner for CannedRunner {
    async fn run_with_env(
        &self,
        argv: &[String],
        env: &CommandEnv,
        cwd: &Path,
    ) -> std::io::Result<CommandOutput> {
        self.dirs.lock().unwrap().push(cwd.to_path_buf());
        self.calls.lock().unwrap().push(argv.to_vec());
        self.envs.lock().unwrap().push(env.clone());
        self.responses
            .lock()
            .unwrap()
            .get(argv)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no canned response for {argv:?}"),
                )
            })
    }

    /// A binary "exists" iff some canned argv invokes it.
    fn which(&self, binary: &str) -> bool {
        self.responses
            .lock()
            .unwrap()
            .keys()
            .any(|argv| argv.first().is_some_and(|b| b == binary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[tokio::test]
    async fn tokio_runner_captures_stdout_and_exit_code() {
        let runner = TokioRunner;
        let out = runner
            .run(
                &["sh".into(), "-c".into(), "printf hi; exit 1".into()],
                Path::new("."),
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, "hi");
        assert_eq!(out.code, 1);
    }

    #[tokio::test]
    async fn tokio_runner_reports_missing_binary_as_error() {
        let runner = TokioRunner;
        let result = runner
            .run(&["definitely-not-a-real-binary-xyz".into()], Path::new("."))
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn canned_runner_replays_programmed_output() {
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: "{}".into(),
                stderr: String::new(),
            },
        );
        let out = runner
            .run(
                &["npm".into(), "audit".into(), "--json".into()],
                Path::new("/repo"),
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, "{}");
        let missing = runner.run(&["pnpm".into()], Path::new("/repo")).await;
        assert!(missing.is_err());
    }
}
