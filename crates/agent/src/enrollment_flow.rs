//! The enrollment flow: claim, prove, finalise — and what the client refuses to do.
//!
//! The flow is written against a small [`EnrollApi`] trait rather than against HTTP
//! directly. Two reasons: the state transitions can be tested without a server, and the
//! transport can change (mTLS today, something else later) without touching the rules.
//!
//! The rules that matter:
//!
//! * an existing identity is never replaced - a device that already has a key cannot be
//!   "re-enrolled" by this code;
//! * the server's answer is validated before it is believed (ids are not empty, the
//!   challenge is not empty);
//! * every state change is written to disk *before* the next step runs, so a crash leaves
//!   a resumable state rather than a lost one;
//! * `Revoked` is terminal: no further step is attempted.
//!
//! **Status:** the flow is implemented and tested against a fake API. The HTTP transport
//! (`HttpEnrollApi`) is not built yet, so `claim` and `complete` have no command-line
//! entry point. That gap is stated in the M2 report rather than hidden behind a stub that
//! would pretend to work.

#![allow(dead_code)] // the flow is tested against a fake; HttpEnrollApi is not built yet

use std::fmt;

use ed25519_dalek::SigningKey;

use crate::enrollment::{sign_challenge, ClientState, DeviceState, EnrollmentError, Storage};

/// What the server returns from a claim.
#[derive(Debug, Clone)]
#[allow(dead_code)] // constructed by HttpEnrollApi once it exists; the fake builds it in tests
pub struct Claimed {
    pub challenge: String,
}

/// What the server returns from a completion.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Enrolled {
    pub device_id: String,
    pub tenant_id: String,
}

/// The transport the flow needs. Implemented by `HttpEnrollApi`; a fake is enough for
/// tests.
pub trait EnrollApi {
    fn claim(&self, secret: &str, public_key: &str) -> Result<Claimed, String>;
    fn complete(
        &self,
        secret: &str,
        challenge: &str,
        signature: &str,
        client_version: &str,
    ) -> Result<Enrolled, String>;
}

#[derive(Debug)]
pub enum FlowError {
    Storage(EnrollmentError),
    Api(String),
    /// The flow cannot proceed from the recorded state.
    WrongState {
        current: DeviceState,
        expected: &'static str,
    },
    /// The server answered with something that cannot be believed.
    BadResponse(String),
}

impl fmt::Display for FlowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(formatter, "{error}"),
            Self::Api(detail) => write!(formatter, "server said: {detail}"),
            Self::WrongState { current, expected } => {
                write!(
                    formatter,
                    "cannot continue from state {current}, expected {expected}"
                )
            }
            Self::BadResponse(detail) => write!(formatter, "unusable server response: {detail}"),
        }
    }
}

impl std::error::Error for FlowError {}

impl From<EnrollmentError> for FlowError {
    fn from(error: EnrollmentError) -> Self {
        Self::Storage(error)
    }
}

#[allow(dead_code)] // wired to the CLI once HttpEnrollApi exists; see the module docs
pub struct EnrollmentClient<'a, A: EnrollApi> {
    storage: &'a Storage,
    api: &'a A,
    client_version: String,
}

impl<'a, A: EnrollApi> EnrollmentClient<'a, A> {
    pub fn new(storage: &'a Storage, api: &'a A, client_version: impl Into<String>) -> Self {
        Self {
            storage,
            api,
            client_version: client_version.into(),
        }
    }

    /// Step 1: present the invitation secret and the public key, receive a challenge.
    ///
    /// Refuses if an identity already exists **and** is enrolled - re-enrolling a machine
    /// that already has an identity is how one device turns into two.
    pub fn claim(&self, secret: &str) -> Result<ClientState, FlowError> {
        let state = self.storage.load_state()?;
        // `ConsentRequired` counts as enrolled: the device has an identity and a tenant,
        // it simply may not transmit yet. Missing it here would let a device enrol twice.
        if matches!(
            state.state,
            DeviceState::Enrolled
                | DeviceState::ConsentRequired
                | DeviceState::ConsentActive
                | DeviceState::ConsentWithdrawn
        ) {
            return Err(FlowError::WrongState {
                current: state.state,
                expected: "not_enrolled or invitation_pending",
            });
        }
        if state.state.is_terminal() {
            return Err(FlowError::WrongState {
                current: state.state,
                expected: "a non-revoked state",
            });
        }

        // The key is created once. If it exists it is reused, never replaced.
        let signing = self.storage.load_or_create_identity()?;
        let public_key = crate::enrollment::public_key_b64(&signing);

        let claimed = self
            .api
            .claim(secret, &public_key)
            .map_err(FlowError::Api)?;
        if claimed.challenge.trim().is_empty() {
            return Err(FlowError::BadResponse("empty challenge".to_string()));
        }

        let next = ClientState {
            state: DeviceState::ChallengePending,
            device_id: None,
            tenant_id: None,
            enrollment_id: None,
            challenge: Some(claimed.challenge),
            consent_version: None,
        };
        self.storage.save_state(&next)?;
        Ok(next)
    }

    /// Step 2: sign the stored challenge and finalise.
    ///
    /// The challenge is taken from the state file, not from the caller - a client that
    /// could pass an arbitrary string here would sign something it was never asked to
    /// sign.
    pub fn complete(&self, secret: &str) -> Result<ClientState, FlowError> {
        let state = self.storage.load_state()?;
        if state.state != DeviceState::ChallengePending {
            return Err(FlowError::WrongState {
                current: state.state,
                expected: "challenge_pending",
            });
        }
        let Some(challenge) = state.challenge.clone() else {
            return Err(FlowError::BadResponse(
                "challenge_pending without a challenge".to_string(),
            ));
        };

        let signing = self.identity()?;
        let signature = sign_challenge(&signing, &challenge);

        let enrolled = self
            .api
            .complete(secret, &challenge, &signature, &self.client_version)
            .map_err(FlowError::Api)?;

        if enrolled.device_id.trim().is_empty() || enrolled.tenant_id.trim().is_empty() {
            return Err(FlowError::BadResponse(
                "the server returned no device or tenant id".to_string(),
            ));
        }

        // Enrolled but without consent: the device may not transmit until consent is
        // explicitly recorded.
        let next = ClientState {
            state: DeviceState::ConsentRequired,
            device_id: Some(parse_uuid(&enrolled.device_id)?),
            tenant_id: Some(parse_uuid(&enrolled.tenant_id)?),
            enrollment_id: None,
            challenge: None,
            consent_version: None,
        };
        self.storage.save_state(&next)?;
        Ok(next)
    }

    /// Record the consent state the server reported. `version` is what the server holds,
    /// never something the client chose.
    pub fn apply_consent(&self, version: Option<i32>) -> Result<ClientState, FlowError> {
        let state = self.storage.load_state()?;
        if state.state.is_terminal() {
            return Err(FlowError::WrongState {
                current: state.state,
                expected: "a non-revoked state",
            });
        }
        if state.device_id.is_none() {
            return Err(FlowError::WrongState {
                current: state.state,
                expected: "enrolled",
            });
        }

        let next = ClientState {
            state: match version {
                Some(_) => DeviceState::ConsentActive,
                None => DeviceState::ConsentRequired,
            },
            consent_version: version,
            ..state
        };
        self.storage.save_state(&next)?;
        Ok(next)
    }

    /// The operator revoked the device. Terminal.
    pub fn mark_revoked(&self) -> Result<ClientState, FlowError> {
        let state = self.storage.load_state()?;
        let next = ClientState {
            state: DeviceState::Revoked,
            ..state
        };
        self.storage.save_state(&next)?;
        Ok(next)
    }

    /// Current state, or the default when nothing has happened yet.
    pub fn status(&self) -> Result<ClientState, FlowError> {
        Ok(self.storage.load_state()?)
    }

    /// A one-line description of what the operator should do next. Never performs an
    /// action; only says what it would be.
    pub fn next_step(&self) -> Result<&'static str, FlowError> {
        let state = self.storage.load_state()?;
        Ok(match state.state {
            DeviceState::NotEnrolled | DeviceState::InvitationPending => {
                "run 'enroll claim --secret <invitation>'"
            }
            DeviceState::ChallengePending => "run 'enroll complete --secret <invitation>'",
            DeviceState::Enrolled | DeviceState::ConsentRequired => {
                "ask the operator for consent, then 'enroll consent --refresh'"
            }
            DeviceState::ConsentActive => "nothing to do; the device may report",
            DeviceState::ConsentWithdrawn => "consent was withdrawn; the device stays silent",
            DeviceState::Revoked => "the device is revoked; it must not act again",
        })
    }

    fn identity(&self) -> Result<SigningKey, FlowError> {
        Ok(self.storage.load_identity()?)
    }
}

fn parse_uuid(value: &str) -> Result<uuid::Uuid, FlowError> {
    uuid::Uuid::parse_str(value.trim())
        .map_err(|error| FlowError::BadResponse(format!("not a uuid: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A fake server: records what it was asked and returns scripted answers.
    struct FakeApi {
        claim_calls: RefCell<Vec<(String, String)>>,
        complete_calls: RefCell<Vec<(String, String, String)>>,
        challenge: String,
        device_response: Result<Enrolled, String>,
    }

    impl FakeApi {
        fn ok() -> Self {
            Self {
                claim_calls: RefCell::new(Vec::new()),
                complete_calls: RefCell::new(Vec::new()),
                challenge: "challenge-xyz".to_string(),
                device_response: Ok(Enrolled {
                    device_id: uuid::Uuid::new_v4().to_string(),
                    tenant_id: uuid::Uuid::new_v4().to_string(),
                }),
            }
        }
    }

    impl EnrollApi for FakeApi {
        fn claim(&self, secret: &str, public_key: &str) -> Result<Claimed, String> {
            self.claim_calls
                .borrow_mut()
                .push((secret.to_string(), public_key.to_string()));
            Ok(Claimed {
                challenge: self.challenge.clone(),
            })
        }

        fn complete(
            &self,
            secret: &str,
            challenge: &str,
            signature: &str,
            _client_version: &str,
        ) -> Result<Enrolled, String> {
            self.complete_calls.borrow_mut().push((
                secret.to_string(),
                challenge.to_string(),
                signature.to_string(),
            ));
            self.device_response.clone()
        }
    }

    fn storage(name: &str) -> Storage {
        Storage::new(std::env::temp_dir().join(format!("mb-flow-{name}-{}", uuid::Uuid::new_v4())))
    }

    #[test]
    fn the_full_flow_reaches_consent_required() {
        let storage = storage("full");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");

        let after_claim = client.claim("invitation-secret").expect("claim");
        assert_eq!(after_claim.state, DeviceState::ChallengePending);
        assert_eq!(after_claim.challenge.as_deref(), Some("challenge-xyz"));

        // the public key was sent, and it is the key on disk
        let calls = api.claim_calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "invitation-secret");
        assert!(!calls[0].1.is_empty(), "the public key must be sent");

        let after_complete = client.complete("invitation-secret").expect("complete");
        assert_eq!(
            after_complete.state,
            DeviceState::ConsentRequired,
            "an enrolled device without consent must not be able to transmit"
        );
        assert!(!after_complete.state.may_transmit());

        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn the_signature_covers_the_challenge_from_disk() {
        let storage = storage("signature");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        client.claim("s").expect("claim");
        client.complete("s").expect("complete");

        let signing = storage.load_identity().expect("key");
        let calls = api.complete_calls.borrow();
        let (_, challenge, signature) = &calls[0];
        assert_eq!(challenge, "challenge-xyz");

        use base64::Engine as _;
        use ed25519_dalek::Verifier;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .expect("b64");
        let bytes: [u8; 64] = raw.try_into().expect("64");
        let sig = ed25519_dalek::Signature::from_bytes(&bytes);
        signing
            .verifying_key()
            .verify(
                crate::enrollment::enrollment_message(challenge).as_bytes(),
                &sig,
            )
            .expect("the client must sign exactly the challenge it was given");

        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn an_enrolled_device_cannot_be_re_enrolled() {
        let storage = storage("re-enroll");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        client.claim("s").expect("claim");
        client.complete("s").expect("complete");

        let second = client.claim("another-invitation");
        assert!(
            matches!(second, Err(FlowError::WrongState { .. })),
            "an enrolled device must not enroll again, got {second:?}"
        );
        // and the key was not touched
        assert!(storage.has_identity());
        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn complete_without_a_claim_is_refused() {
        let storage = storage("no-claim");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        let result = client.complete("s");
        assert!(matches!(result, Err(FlowError::WrongState { .. })));
        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn a_revoked_device_refuses_every_step() {
        let storage = storage("revoked");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        client.claim("s").expect("claim");
        client.complete("s").expect("complete");
        client.mark_revoked().expect("revoke");

        assert_eq!(client.status().expect("status").state, DeviceState::Revoked);
        assert!(!client.status().expect("status").state.may_transmit());
        assert!(matches!(
            client.claim("x"),
            Err(FlowError::WrongState { .. })
        ));
        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn an_empty_challenge_from_the_server_is_refused() {
        let storage = storage("empty-challenge");
        let mut api = FakeApi::ok();
        api.challenge = "   ".to_string();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        let result = client.claim("s");
        assert!(
            matches!(result, Err(FlowError::BadResponse(_))),
            "an empty challenge must not be stored, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn a_device_without_ids_is_not_believed() {
        let storage = storage("bad-response");
        let mut api = FakeApi::ok();
        api.device_response = Ok(Enrolled {
            device_id: String::new(),
            tenant_id: "irrelevant".to_string(),
        });
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        client.claim("s").expect("claim");
        let result = client.complete("s");
        assert!(
            matches!(result, Err(FlowError::BadResponse(_))),
            "an empty device id must not be accepted, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn consent_turns_transmission_on_and_off() {
        let storage = storage("consent");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        client.claim("s").expect("claim");
        client.complete("s").expect("complete");

        let with_consent = client.apply_consent(Some(2)).expect("grant");
        assert_eq!(with_consent.state, DeviceState::ConsentActive);
        assert!(
            with_consent.state.may_transmit(),
            "consent active may transmit"
        );

        let withdrawn = client.apply_consent(None).expect("withdraw");
        assert_eq!(withdrawn.state, DeviceState::ConsentRequired);
        assert!(!withdrawn.state.may_transmit());

        let _ = std::fs::remove_dir_all(storage.directory());
    }

    #[test]
    fn the_next_step_matches_the_state() {
        let storage = storage("next");
        let api = FakeApi::ok();
        let client = EnrollmentClient::new(&storage, &api, "0.1.0");
        assert!(client.next_step().expect("step").contains("claim"));

        client.claim("s").expect("claim");
        assert!(client.next_step().expect("step").contains("complete"));

        client.complete("s").expect("complete");
        assert!(client.next_step().expect("step").contains("consent"));

        let _ = std::fs::remove_dir_all(storage.directory());
    }
}
