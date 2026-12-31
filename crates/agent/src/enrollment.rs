//! Device identity, enrollment state and local key storage.
//!
//! Two rules shape this module, and both are about what must *not* happen:
//!
//! 1. **A device identity is created once and never replaced.** If a key file exists, it is
//!    loaded. If it cannot be read or parsed, the process fails loudly instead of
//!    generating a new identity - silently minting a second identity for the same machine
//!    is how a device becomes untraceable.
//! 2. **The private key never leaves the device.** It is written to a file that only the
//!    owner can read (0600, directory 0700) and created with `O_EXCL`, so two concurrent
//!    starts cannot overwrite each other's identity.
//!
//! **Status:** storage and state machine are complete and tested. The command line today
//! wires `status`, `init` and `path`; `claim` and `complete` need the HTTP transport that
//! does not exist yet, so they use these functions only from tests. The `allow(dead_code)`
//! below marks exactly that gap instead of hiding it.
//!
//! The state file records where the device is in the enrollment flow. It is written
//! atomically (temp file, then rename) so a crash mid-write cannot leave a half state,
//! and it is never trusted over the key: an `Enrolled` state without a key is an error,
//! not a reason to create one.

#![allow(dead_code)] // storage + state machine are used by the flow, which has no HTTP transport yet

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

/// The enrollment lifecycle as the device sees it.
///
/// The states are deliberately explicit rather than flags: a device can be *invited* but
/// not yet claimed, *claimed* but not yet signed, and enrolled but without consent. Each
/// transition is checked, so the client cannot reach a state whose prerequisites are
/// missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    /// No key material on disk.
    NotEnrolled,
    /// An invitation secret was stored; the device has not claimed it yet.
    InvitationPending,
    /// Claimed: a challenge is stored and has to be signed.
    ChallengePending,
    /// Enrollment completed; the device has an id and a tenant.
    Enrolled,
    /// Enrolled, but no active consent - nothing may be transmitted.
    ConsentRequired,
    /// Enrolled and consent is active for at least one category.
    ConsentActive,
    /// Consent was withdrawn; the device stays enrolled but silent.
    ConsentWithdrawn,
    /// Revoked by the operator. Terminal: the device must not act again.
    Revoked,
}

#[allow(dead_code)] // see the module header: used by the flow once the transport exists
impl DeviceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotEnrolled => "not_enrolled",
            Self::InvitationPending => "invitation_pending",
            Self::ChallengePending => "challenge_pending",
            Self::Enrolled => "enrolled",
            Self::ConsentRequired => "consent_required",
            Self::ConsentActive => "consent_active",
            Self::ConsentWithdrawn => "consent_withdrawn",
            Self::Revoked => "revoked",
        }
    }

    /// May the device send telemetry in this state?
    ///
    /// Only `ConsentActive` allows it. Every other state - including `Enrolled` - means:
    /// keep the data local.
    pub fn may_transmit(self) -> bool {
        matches!(self, Self::ConsentActive)
    }

    /// Is this state terminal?
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Revoked)
    }
}

impl fmt::Display for DeviceState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientState {
    pub state: DeviceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consent_version: Option<i32>,
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            state: DeviceState::NotEnrolled,
            device_id: None,
            tenant_id: None,
            enrollment_id: None,
            challenge: None,
            consent_version: None,
        }
    }
}

impl ClientState {
    /// Check that the recorded state is consistent with itself.
    ///
    /// A state file can be edited, restored from a backup of another machine, or left
    /// behind by an older version. Each of those is a reason to refuse rather than to
    /// guess.
    pub fn validate(&self) -> Result<(), EnrollmentError> {
        use DeviceState::*;
        match self.state {
            NotEnrolled => {
                if self.device_id.is_some() {
                    return Err(EnrollmentError::InconsistentState(
                        "not_enrolled state carries a device id".to_string(),
                    ));
                }
            }
            InvitationPending => {
                if self.enrollment_id.is_none() {
                    return Err(EnrollmentError::InconsistentState(
                        "invitation_pending without an enrollment id".to_string(),
                    ));
                }
            }
            ChallengePending => {
                // The client holds the invitation secret, not the server's enrollment id,
                // so only the challenge is required here.
                if self.challenge.is_none() {
                    return Err(EnrollmentError::InconsistentState(
                        "challenge_pending without a challenge".to_string(),
                    ));
                }
            }
            Enrolled | ConsentRequired | ConsentActive | ConsentWithdrawn => {
                if self.device_id.is_none() || self.tenant_id.is_none() {
                    return Err(EnrollmentError::InconsistentState(format!(
                        "{} without a device and tenant id",
                        self.state.as_str()
                    )));
                }
            }
            Revoked => {}
        }
        if self.state == ConsentActive && self.consent_version.is_none() {
            return Err(EnrollmentError::InconsistentState(
                "consent_active without a consent version".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
#[allow(dead_code)] // NoIdentity/UnusableIdentity surface once claim/complete are wired
pub enum EnrollmentError {
    Io(String),
    InconsistentState(String),
    AlreadyEnrolled,
    NoIdentity,
    /// The private key file exists but cannot be used. Never silently replaced.
    UnusableIdentity(String),
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(detail) => write!(formatter, "io error: {detail}"),
            Self::InconsistentState(detail) => write!(formatter, "inconsistent state: {detail}"),
            Self::AlreadyEnrolled => formatter
                .write_str("a device identity already exists; refusing to create a second one"),
            Self::NoIdentity => formatter.write_str("no device identity on this host"),
            Self::UnusableIdentity(detail) => {
                write!(formatter, "existing device identity is unusable: {detail}")
            }
        }
    }
}

impl std::error::Error for EnrollmentError {}

/// Where the device keeps its identity and state.
#[derive(Debug, Clone)]
pub struct Storage {
    directory: PathBuf,
}

impl Storage {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            directory: dir.into(),
        }
    }

    /// Default location, honouring `XDG_CONFIG_HOME`.
    pub fn default_location() -> Self {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
                PathBuf::from(home).join(".config")
            });
        Self::new(base.join("mendicant-bias"))
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    fn key_path(&self) -> PathBuf {
        self.directory.join("identity.key")
    }

    fn state_path(&self) -> PathBuf {
        self.directory.join("state.json")
    }

    /// Does a key exist? Used to decide between "first start" and "restore".
    pub fn has_identity(&self) -> bool {
        self.key_path().exists()
    }

    /// Create the identity **only if none exists**.
    ///
    /// `create_new(true)` maps to `O_EXCL`: two processes starting at the same time cannot
    /// both win, and an existing key is never overwritten - even by this function.
    pub fn create_identity(&self) -> Result<SigningKey, EnrollmentError> {
        self.ensure_directory()?;
        // 32 bytes from the operating system, then a key from them. `SigningKey::generate`
        // would need a rand_core adapter; this is the same thing with one dependency less.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|error| EnrollmentError::Io(format!("randomness: {error}")))?;
        let signing = SigningKey::from_bytes(&seed);
        seed.fill(0);
        let encoded = encode_key(&signing);

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.key_path())
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    EnrollmentError::AlreadyEnrolled
                } else {
                    EnrollmentError::Io(error.to_string())
                }
            })?;
        file.write_all(encoded.as_bytes())
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;
        file.sync_all()
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;
        Ok(signing)
    }

    /// Load the identity. Refuses with a clear error instead of creating a new one.
    #[allow(dead_code)] // used by the flow once the HTTP transport exists
    pub fn load_identity(&self) -> Result<SigningKey, EnrollmentError> {
        let path = self.key_path();
        if !path.exists() {
            return Err(EnrollmentError::NoIdentity);
        }
        let text = fs::read_to_string(&path).map_err(|error| {
            EnrollmentError::UnusableIdentity(format!("cannot read {}: {error}", path.display()))
        })?;
        decode_key(text.trim()).ok_or_else(|| {
            EnrollmentError::UnusableIdentity(format!(
                "{} does not contain a valid key; refusing to replace it",
                path.display()
            ))
        })
    }

    /// Load the identity if it exists, create one otherwise. Never replaces.
    #[allow(dead_code)] // used by the flow once the HTTP transport exists
    pub fn load_or_create_identity(&self) -> Result<SigningKey, EnrollmentError> {
        if self.has_identity() {
            self.load_identity()
        } else {
            self.create_identity()
        }
    }

    pub fn load_state(&self) -> Result<ClientState, EnrollmentError> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(ClientState::default());
        }
        let text = fs::read_to_string(&path)
            .map_err(|error| EnrollmentError::Io(format!("cannot read state: {error}")))?;
        let state: ClientState = serde_json::from_str(&text).map_err(|error| {
            EnrollmentError::InconsistentState(format!("state file is not valid JSON: {error}"))
        })?;
        state.validate()?;
        Ok(state)
    }

    /// Write the state atomically: a crash cannot leave half a file.
    #[allow(dead_code)] // used by the flow once the transport is wired
    pub fn save_state(&self, state: &ClientState) -> Result<(), EnrollmentError> {
        state.validate()?;
        self.ensure_directory()?;
        let target = self.state_path();
        let temporary = self.directory.join("state.json.tmp");

        let json = serde_json::to_string_pretty(state)
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;
        file.write_all(json.as_bytes())
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;
        file.sync_all()
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;
        drop(file);

        fs::rename(&temporary, &target)
            .map_err(|error| EnrollmentError::Io(format!("cannot replace state: {error}")))?;
        Ok(())
    }

    fn ensure_directory(&self) -> Result<(), EnrollmentError> {
        if self.directory.exists() {
            // tighten permissions on an existing directory
            let _ = fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700));
            return Ok(());
        }
        fs::create_dir_all(&self.directory).map_err(|error| {
            EnrollmentError::Io(format!(
                "cannot create {}: {error}",
                self.directory.display()
            ))
        })?;
        fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))
            .map_err(|error| EnrollmentError::Io(error.to_string()))?;
        Ok(())
    }
}

/// The device's public key, base64 encoded - what goes into the claim request.
pub fn public_key_b64(signing: &SigningKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes())
}

/// The domain prefix of the signed message.
///
/// **Must be byte-identical to the server's `ENROLLMENT_DOMAIN`**, including the separator.
/// Two implementations that build the signed string independently are exactly how a client
/// and a server drift apart; the string is therefore part of the wire contract, not an
/// implementation detail.
pub const ENROLLMENT_DOMAIN: &str = "mendicant-bias/enrollment/v1";

/// The bytes the device signs, and the server verifies.
pub fn enrollment_message(challenge: &str) -> String {
    format!("{ENROLLMENT_DOMAIN}|{challenge}")
}

/// Sign a challenge. The signature proves possession of the device key.
pub fn sign_challenge(signing: &SigningKey, challenge: &str) -> String {
    use base64::Engine as _;
    use ed25519_dalek::Signer;
    let message = enrollment_message(challenge);
    base64::engine::general_purpose::STANDARD.encode(signing.sign(message.as_bytes()).to_bytes())
}

fn encode_key(signing: &SigningKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(signing.to_bytes())
}

fn decode_key(text: &str) -> Option<SigningKey> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()?;
    let bytes: [u8; 32] = raw.try_into().ok()?;
    Some(SigningKey::from_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage(name: &str) -> Storage {
        let dir = std::env::temp_dir().join(format!("mb-client-{}-{}", name, uuid::Uuid::new_v4()));
        Storage::new(dir)
    }

    #[test]
    fn only_consent_active_may_transmit() {
        for state in [
            DeviceState::NotEnrolled,
            DeviceState::InvitationPending,
            DeviceState::ChallengePending,
            DeviceState::Enrolled,
            DeviceState::ConsentRequired,
            DeviceState::ConsentWithdrawn,
            DeviceState::Revoked,
        ] {
            assert!(!state.may_transmit(), "{state} must not transmit");
        }
        assert!(DeviceState::ConsentActive.may_transmit());
    }

    #[test]
    fn a_created_identity_is_stable_across_restarts() {
        let storage = temp_storage("restart");
        let first = storage.create_identity().expect("create");
        let reloaded = storage.load_identity().expect("load");
        assert_eq!(
            first.to_bytes(),
            reloaded.to_bytes(),
            "the key must survive a restart"
        );
        let _ = fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn a_second_identity_is_refused() {
        let storage = temp_storage("second");
        storage.create_identity().expect("first");
        let result = storage.create_identity();
        assert!(
            matches!(result, Err(EnrollmentError::AlreadyEnrolled)),
            "a second create must be refused, got {result:?}"
        );
        let _ = fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn the_key_file_is_not_readable_by_others() {
        let storage = temp_storage("perms");
        storage.create_identity().expect("create");
        let metadata = fs::metadata(storage.directory().join("identity.key")).expect("metadata");
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the key must be owner-only, got {mode:o}");
        let _ = fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn a_corrupt_key_file_is_not_replaced() {
        let storage = temp_storage("corrupt");
        storage.create_identity().expect("create");
        let path = storage.directory().join("identity.key");
        fs::write(&path, "not-a-key").expect("corrupt it");

        let result = storage.load_or_create_identity();
        assert!(
            matches!(result, Err(EnrollmentError::UnusableIdentity(_))),
            "a corrupt identity must be reported, not replaced, got {result:?}"
        );
        // and the file is untouched
        assert_eq!(fs::read_to_string(&path).expect("read"), "not-a-key");
        let _ = fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn the_default_state_is_not_enrolled() {
        let storage = temp_storage("default");
        assert_eq!(storage.load_state().expect("state"), ClientState::default());
        assert_eq!(ClientState::default().state, DeviceState::NotEnrolled);
        let _ = fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn state_survives_a_restart() {
        let storage = temp_storage("state-restart");
        let state = ClientState {
            state: DeviceState::ConsentActive,
            device_id: Some(uuid::Uuid::new_v4()),
            tenant_id: Some(uuid::Uuid::new_v4()),
            enrollment_id: None,
            challenge: None,
            consent_version: Some(3),
        };
        storage.save_state(&state).expect("save");
        assert_eq!(storage.load_state().expect("load"), state);
        let _ = fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn inconsistent_states_are_refused() {
        let cases = [
            ClientState {
                state: DeviceState::ChallengePending,
                ..Default::default()
            },
            ClientState {
                state: DeviceState::Enrolled,
                ..Default::default()
            },
            ClientState {
                state: DeviceState::ConsentActive,
                device_id: Some(uuid::Uuid::new_v4()),
                tenant_id: Some(uuid::Uuid::new_v4()),
                consent_version: None,
                ..Default::default()
            },
        ];
        for state in cases {
            assert!(
                state.validate().is_err(),
                "{:?} must be refused",
                state.state
            );
        }
    }

    #[test]
    fn a_valid_consent_active_state_passes() {
        let state = ClientState {
            state: DeviceState::ConsentActive,
            device_id: Some(uuid::Uuid::new_v4()),
            tenant_id: Some(uuid::Uuid::new_v4()),
            enrollment_id: None,
            challenge: None,
            consent_version: Some(1),
        };
        state.validate().expect("valid");
    }

    #[test]
    fn signing_a_challenge_produces_a_verifiable_signature() {
        let storage = temp_storage("sign");
        let signing = storage.create_identity().expect("create");
        let challenge = "challenge-abc";
        let signature = sign_challenge(&signing, challenge);

        use base64::Engine as _;
        use ed25519_dalek::Verifier;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .expect("b64");
        let bytes: [u8; 64] = raw.try_into().expect("64 bytes");
        let sig = ed25519_dalek::Signature::from_bytes(&bytes);
        signing
            .verifying_key()
            .verify(enrollment_message(challenge).as_bytes(), &sig)
            .expect("the signature must verify over the domain-bound message");
        let _ = fs::remove_dir_all(storage.directory());
    }
}
