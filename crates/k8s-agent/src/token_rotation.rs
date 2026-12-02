//! Thread-safe live Bearer token handle (`LiveAgentToken`) and atomic `0600` disk persistence.

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use common::{
    AgentResponse, AgentTokenRotatedAck, ErrorCode, InStreamRedactor, RotateAgentTokenRequest,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::AgentConfig;
pub use crate::config::token_file::validate_agent_bearer_token;
use crate::config::token_file::{
    TokenFileError, read_persisted_token_if_exists, validate_token_file_path,
};

/// Shared live Bearer token handle coordinating `AgentDispatcher` rotations and `tunnel_client` reconnects.
pub struct LiveAgentToken {
    token: Arc<RwLock<Option<SecretString>>>,
    token_file: Option<PathBuf>,
    rotation_lock: Arc<Mutex<()>>,
    reconnect_tx: watch::Sender<u64>,
}

impl fmt::Debug for LiveAgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_token = self
            .token
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        f.debug_struct("LiveAgentToken")
            .field("has_token", &has_token)
            .field("token", &if has_token { "[REDACTED]" } else { "<none>" })
            .field("token_file", &self.token_file)
            .finish()
    }
}

impl LiveAgentToken {
    /// Creates a new live token handle from an optional initial secret and persistence path.
    pub fn new(initial_token: Option<SecretString>, token_file: Option<PathBuf>) -> Self {
        let (reconnect_tx, _) = watch::channel(0_u64);
        Self {
            token: Arc::new(RwLock::new(initial_token)),
            token_file,
            rotation_lock: Arc::new(Mutex::new(())),
            reconnect_tx,
        }
    }

    /// Initializes the handle from a loaded [`AgentConfig`].
    pub fn from_config(config: &AgentConfig) -> Self {
        Self::new(config.auth_token.clone(), config.token_file.clone())
    }

    /// Reloads from `config.token_file` if present on disk, falling back to `config.auth_token`.
    pub fn reload_from_config(config: &AgentConfig) -> Result<Self, TokenFileError> {
        let persisted = match config.token_file {
            Some(ref path) => read_persisted_token_if_exists(path)?,
            None => None,
        };
        Ok(Self::new(
            persisted.or_else(|| config.auth_token.clone()),
            config.token_file.clone(),
        ))
    }

    /// Returns a cloned snapshot of the active Bearer token without holding locks across `.await`.
    pub fn current_secret(&self) -> Option<SecretString> {
        self.token
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Exposes the current token wrapped in [`Zeroizing`] for explicit boundary callers/tests.
    pub fn expose_current_token(&self) -> Option<Zeroizing<String>> {
        self.current_secret()
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()))
    }

    /// Returns the configured `AGENT_TOKEN_FILE` path, if any.
    pub fn token_file(&self) -> Option<&Path> {
        self.token_file.as_deref()
    }

    /// Subscribes to token-rotation reconnect generation updates.
    pub fn subscribe_reconnect(&self) -> watch::Receiver<u64> {
        self.reconnect_tx.subscribe()
    }

    /// Signals active tunnel sessions to drain outbound frames and reconnect using the rotated token.
    pub fn notify_reconnect(&self) {
        self.reconnect_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Validates, atomically persists (`0600`), and swaps the active Bearer token into memory.
    ///
    /// Disk persistence errors leave the active in-memory token untouched so the pre-rotation token
    /// remains valid throughout the control-plane grace window.
    #[tracing::instrument(skip(self, req), fields(grace_secs = req.grace_secs, has_token_file = self.token_file.is_some()))]
    pub async fn apply_rotation(
        &self,
        req: &RotateAgentTokenRequest,
    ) -> Result<AgentTokenRotatedAck, (ErrorCode, String)> {
        let _guard = self.rotation_lock.lock().await;

        if let Err(err) = req.validate() {
            return Err((
                ErrorCode::InvalidInput,
                InStreamRedactor::redact_str(&err.to_string()),
            ));
        }
        let raw_token = req.new_token.expose_secret();
        if let Err(msg) = validate_agent_bearer_token(raw_token) {
            return Err((ErrorCode::InvalidInput, msg));
        }

        let persisted_path = if let Some(ref path) = self.token_file {
            let path_owned = path.clone();
            let secret_owned = Zeroizing::new(raw_token.to_owned());
            match tokio::task::spawn_blocking(move || {
                persist_token_file_atomic_0600(&path_owned, &secret_owned)
            })
            .await
            {
                Ok(Ok(())) => Some(path.display().to_string()),
                Ok(Err(err)) => {
                    let code = match err {
                        TokenFileError::Forbidden(_) => ErrorCode::Forbidden,
                        TokenFileError::InvalidInput(_) => ErrorCode::InvalidInput,
                        TokenFileError::Io(_) => ErrorCode::InternalError,
                    };
                    let msg = err.scrubbed_message();
                    tracing::warn!(%code, error = %msg, "agent token file persistence failed; keeping previous token");
                    return Err((code, msg));
                }
                Err(join_err) => {
                    return Err((
                        ErrorCode::InternalError,
                        InStreamRedactor::redact_str(&format!(
                            "token persistence task failed: {join_err}"
                        )),
                    ));
                }
            }
        } else {
            None
        };

        {
            let mut guard = self
                .token
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(req.new_token.clone());
        }

        let ack = AgentTokenRotatedAck {
            applied: true,
            persisted_path: persisted_path.clone(),
            message: if persisted_path.is_some() {
                "agent token rotated and persisted".to_owned()
            } else {
                "agent token rotated in memory".to_owned()
            },
        };
        if let Err(err) = ack.validate() {
            return Err((
                ErrorCode::InternalError,
                InStreamRedactor::redact_str(&err.to_string()),
            ));
        }
        tracing::info!(
            persisted = persisted_path.is_some(),
            "agent bearer token rotated in memory"
        );
        Ok(ack)
    }

    /// Executes [`AgentCommand::RotateAgentToken`] and maps results into [`AgentResponse`].
    pub async fn rotate_command(&self, req: RotateAgentTokenRequest) -> AgentResponse {
        match self.apply_rotation(&req).await {
            Ok(ack) => AgentResponse::AgentTokenRotated(ack),
            Err((code, message)) => AgentResponse::Error { code, message },
        }
    }
}

struct TempTokenFileGuard(Option<PathBuf>);

impl Drop for TempTokenFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup temp token file failed");
        }
    }
}

fn persist_token_file_atomic_0600(
    target_path: &Path,
    token_secret: &str,
) -> Result<(), TokenFileError> {
    validate_token_file_path(target_path)?;
    let parent = target_path.parent().ok_or_else(|| {
        TokenFileError::Forbidden("AGENT_TOKEN_FILE lacks parent directory".to_owned())
    })?;

    let parent_existed = match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(TokenFileError::Forbidden(format!(
                    "AGENT_TOKEN_FILE parent `{}` must be a real non-symlink directory",
                    parent.display()
                )));
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(TokenFileError::Io(err)),
    };

    if !parent_existed {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }

    // Re-validate after parent exists so canonical ancestor checks run against real directories.
    validate_token_file_path(target_path)?;
    reject_symlink_or_non_regular(target_path)?;

    let tmp_path = parent.join(format!(".agent-token.tmp.{}", Uuid::new_v4()));
    let mut guard = TempTokenFileGuard(Some(tmp_path.clone()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(token_secret.as_bytes())?;
    file.sync_all()?;
    drop(file);

    reject_symlink_or_non_regular(target_path)?;
    fs::rename(&tmp_path, target_path)?;
    guard.0 = None;
    sync_parent_dir(parent)?;
    Ok(())
}

fn reject_symlink_or_non_regular(target_path: &Path) -> Result<(), TokenFileError> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(TokenFileError::Forbidden(format!(
                    "refusing to overwrite symlink or non-regular AGENT_TOKEN_FILE `{}`",
                    target_path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(TokenFileError::Io(err)),
    }
}

fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        OpenOptions::new().read(true).open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _unused = dir;
    Ok(())
}
