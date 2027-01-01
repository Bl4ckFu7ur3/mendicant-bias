//! Certificate revocation: a CRL the operator publishes, checked before a client is
//! trusted.
//!
//! Until now revocation worked only one way: the service looked up the device row on every
//! request and refused a revoked device. That closes our own revocation, but it cannot see
//! a certificate the *CA* revoked - a stolen laptop, a compromised key reported to the
//! operator. Such a certificate completes the handshake and is only stopped by the device
//! row, which is a different question.
//!
//! This module closes that gap for CRLs:
//!
//! * the operator publishes a CRL at a path the service is configured with;
//! * the list is parsed, its signature verified against the operator CA, and its validity
//!   window checked;
//! * a revoked serial number is refused during the TLS handshake, before any request is
//!   read.
//!
//! **OCSP is not implemented.** A real OCSP client means HTTP transport to the responder,
//! signed response parsing, nonce handling and a caching policy - and a half-implemented
//! OCSP is worse than none, because it looks like a revocation check and is not. If
//! `MB_OCSP_URL` is set the service refuses to start rather than silently ignoring it.
//!
//! **Fail closed.** If a CRL is configured but cannot be read or verified, the service
//! refuses to start. A revocation list that silently stops being checked is the failure
//! mode that makes CRLs useless.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

use x509_parser::prelude::*;

/// A parsed and verified CRL, reduced to what a handshake needs.
#[derive(Debug)]
pub struct RevocationList {
    serials: HashSet<Vec<u8>>,
    this_update: i64,
    next_update: Option<i64>,
    source: PathBuf,
    /// When the list was last read from disk, used to skip untouched files.
    loaded_at: SystemTime,
    /// The file size at that moment: mtime can be preserved by `cp -p`, size rarely is.
    loaded_size: u64,
}

impl RevocationList {
    /// Is this serial number revoked?
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        self.serials.contains(serial)
    }

    pub fn len(&self) -> usize {
        self.serials.len()
    }

    pub fn is_empty(&self) -> bool {
        self.serials.is_empty()
    }

    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Parse a CRL from PEM or DER bytes.
    ///
    /// The signature is verified against `issuer_der` - the operator CA - so a CRL planted
    /// next to the service cannot revoke arbitrary devices. The validity window is checked
    /// against `now` (unix seconds): a stale list is a list that no longer describes
    /// reality.
    /// Parse against any of the operator CAs.
    ///
    /// A bundle may hold more than one CA (rotation, or separate server and client CAs). The
    /// list belongs to exactly one of them, and only that one verifies its signature - so the
    /// issuer is found rather than assumed. The previous version always used the first
    /// certificate of the bundle, which silently ignored revocations published by any other.
    pub fn parse_any(
        bytes: &[u8],
        issuer_ders: &[Vec<u8>],
        now: i64,
        source: PathBuf,
    ) -> Result<Self, String> {
        let mut last = String::from("no CA certificate given");
        for issuer in issuer_ders {
            match Self::parse(bytes, issuer, now, source.clone()) {
                Ok(list) => return Ok(list),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    pub fn parse(
        bytes: &[u8],
        issuer_der: &[u8],
        now: i64,
        source: impl Into<PathBuf>,
    ) -> Result<Self, String> {
        let decoded = pem_or_der(bytes);
        let der: &[u8] = decoded.as_ref();
        let (_, crl) =
            x509_parser::parse_x509_crl(der).map_err(|error| format!("not a CRL: {error}"))?;

        // Signature check against the operator CA, so the list is trustworthy.
        let issuer = x509_parser::certificate::X509Certificate::from_der(issuer_der)
            .map_err(|error| format!("issuer is not a certificate: {error}"))?
            .1;
        crl.verify_signature(issuer.public_key())
            .map_err(|error| format!("CRL signature does not verify against the CA: {error}"))?;

        // Validity window. `next_update` is where the CA promises a fresh list; a missing
        // one is allowed by the standard and treated as "no promise", not as "valid
        // forever".
        let this_update = crl.last_update().timestamp();
        let next_update = crl.next_update().map(|time| time.timestamp());
        if now < this_update {
            return Err(format!(
                "CRL is not yet valid (thisUpdate is {} seconds in the future)",
                this_update - now
            ));
        }
        if let Some(next) = next_update {
            if now > next {
                return Err(format!(
                    "CRL expired {} seconds ago; publish a fresh list",
                    now - next
                ));
            }
        }

        let mut serials = HashSet::new();
        for revoked in crl.iter_revoked_certificates() {
            serials.insert(revoked.raw_serial().to_vec());
        }

        Ok(Self {
            serials,
            this_update,
            next_update,
            source: source.into(),
            loaded_at: SystemTime::now(),
            loaded_size: 0,
        })
    }

    /// Reload from disk when the file changed. Returns true when a new list was loaded.
    ///
    /// Called before a handshake is accepted, so a fresh CRL takes effect without a
    /// restart. Otherwise a revocation would only apply after an operator restarts the
    /// service, which is exactly when nobody is around.
    /// Reload and re-verify against any of the operator CAs.
    ///
    /// Same as `reload_if_changed`, but a bundle may hold several CAs and the list belongs to
    /// exactly one of them.
    pub fn reload_against_any(
        &mut self,
        issuer_ders: &[Vec<u8>],
        now: i64,
    ) -> Result<bool, String> {
        let Ok(metadata) = std::fs::metadata(&self.source) else {
            return Ok(false);
        };
        let Ok(modified) = metadata.modified() else {
            return Ok(false);
        };
        // N-4: mtime alone is not enough. `cp -p`, `rsync -t` and image rebuilds preserve it, so a
        // fresh list carrying old timestamps was skipped and the previous (possibly outdated)
        // list stayed in force - silently, which is the worst property a revocation mechanism can
        // have. The length is checked as a cheap second signal.
        let size = metadata.len();
        if modified <= self.loaded_at && size == self.loaded_size {
            return Ok(false);
        }
        let bytes = std::fs::read(&self.source)
            .map_err(|error| format!("cannot read {}: {error}", self.source.display()))?;
        let fresh = Self::parse_any(&bytes, issuer_ders, now, self.source.clone())?;
        self.serials = fresh.serials;
        self.this_update = fresh.this_update;
        self.next_update = fresh.next_update;
        self.loaded_at = modified;
        self.loaded_size = size;
        Ok(true)
    }

    pub fn reload_if_changed(&mut self, issuer_der: &[u8], now: i64) -> Result<bool, String> {
        let metadata = std::fs::metadata(&self.source)
            .map_err(|error| format!("cannot stat {}: {error}", self.source.display()))?;
        let modified = metadata
            .modified()
            .map_err(|error| format!("cannot read mtime: {error}"))?;
        if modified <= self.loaded_at {
            return Ok(false);
        }
        let bytes = std::fs::read(&self.source)
            .map_err(|error| format!("cannot read {}: {error}", self.source.display()))?;
        let fresh = Self::parse(&bytes, issuer_der, now, self.source.clone())?;
        self.serials = fresh.serials;
        self.this_update = fresh.this_update;
        self.next_update = fresh.next_update;
        self.loaded_at = modified;
        self.loaded_size = std::fs::metadata(&self.source)
            .map(|m| m.len())
            .unwrap_or(0);
        Ok(true)
    }

    /// Whether the list has passed its `nextUpdate`.
    pub fn is_stale(&self, now: i64) -> bool {
        self.next_update.is_some_and(|next| now > next)
    }
}

fn pem_or_der(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(bytes) {
        if !pem.contents.is_empty() {
            return std::borrow::Cow::Owned(pem.contents);
        }
    }
    std::borrow::Cow::Borrowed(bytes)
}

/// A shared revocation list that can be refreshed while the service runs.
#[derive(Debug)]
pub struct RevocationChecker {
    list: RwLock<Option<RevocationList>>,
    /// Every CA of the operator bundle - the list is verified against its issuer, which may
    /// be any of them.
    issuer_ders: Vec<Vec<u8>>,
}

impl RevocationChecker {
    /// No CRL configured: nothing to check, and the caller says so in its documentation.
    pub fn disabled() -> Self {
        Self {
            list: RwLock::new(None),
            issuer_ders: Vec::new(),
        }
    }

    pub fn new(list: RevocationList, issuer_ders: Vec<Vec<u8>>) -> Self {
        Self {
            list: RwLock::new(Some(list)),
            issuer_ders,
        }
    }

    /// Is this certificate revoked? A missing list means "not configured", not "revoked".
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        match self.list.read() {
            Ok(guard) => guard.as_ref().is_some_and(|list| list.is_revoked(serial)),
            // A poisoned lock must not lift a revocation check.
            Err(_) => true,
        }
    }

    /// Refresh from disk if the file changed. Called before accepting a handshake.
    pub fn refresh(&self, now: i64) {
        let Ok(mut guard) = self.list.write() else {
            return;
        };
        if let Some(list) = guard.as_mut() {
            // A failed reload keeps the previous list: a broken new file must not
            // silently turn revocation off.
            let _ = list.reload_against_any(&self.issuer_ders, now);

            // The review found that `nextUpdate` was only checked when the file was read: a
            // service that started with a valid list ran past its expiry indefinitely, and
            // the promise "a stale list is refused" quietly stopped being true. Refusing the
            // list at runtime would mean turning revocation off mid-flight, which is worse -
            // so the service keeps the entries and says so, loudly, every refresh.
            if list.is_stale(now) {
                eprintln!(
                    "warning: the CRL at {} expired (nextUpdate passed); no new revocations \
                     are being picked up. Publish a fresh list.",
                    list.source().display()
                );
            }
        }
    }

    /// Whether the configured list has expired - for the health endpoint.
    pub fn is_stale(&self, now: i64) -> bool {
        self.list
            .read()
            .map(|guard| guard.as_ref().is_some_and(|list| list.is_stale(now)))
            .unwrap_or(true)
    }

    pub fn is_configured(&self) -> bool {
        self.list
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(true)
    }
}

/// Load the CRL the service is configured with.
pub fn load(path: &str, issuer_der: &[u8]) -> Result<RevocationList, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("cannot read CRL {path}: {error}"))?;
    let now = unix_now();
    RevocationList::parse(&bytes, issuer_der, now, path)
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pem_block_is_decoded_to_der() {
        let pem = b"-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_or_der(pem).as_ref(), b"hello");
    }

    #[test]
    fn der_input_passes_through() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        assert_eq!(pem_or_der(&der).as_ref(), &der);
    }

    #[test]
    fn garbage_is_rejected_with_a_message() {
        let error = RevocationList::parse(b"not a crl at all", b"not a cert", 0, "x").unwrap_err();
        assert!(
            error.contains("not a CRL") || error.contains("issuer"),
            "unexpected message: {error}"
        );
    }

    #[test]
    fn a_poisoned_lock_refuses_rather_than_allows() {
        let checker = RevocationChecker::disabled();
        // poison the lock on purpose
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = checker.list.write().unwrap();
            panic!("poison");
        }));
        assert!(
            checker.is_revoked(b"anything"),
            "a broken lock must not report a certificate as fine"
        );
    }

    #[test]
    fn a_disabled_checker_reports_nothing_revoked() {
        let checker = RevocationChecker::disabled();
        assert!(!checker.is_configured());
        assert!(!checker.is_revoked(b"deadbeef"));
    }

    /// A real CRL, signed by a real CA - generated once with openssl from a throwaway issuer
    /// and committed without any private key. This is the test that proves the parser and
    /// the signature check work on actual DER, not just on my reading of the standard.
    #[test]
    fn a_real_crl_marks_its_serial_as_revoked() {
        const CRL: &[u8] = include_bytes!("../tests/fixtures/test-crl.pem");
        const CA: &[u8] = include_bytes!("../tests/fixtures/test-ca.pem");

        let der = pem_or_der(CA);
        use x509_parser::prelude::FromDer;
        // The CA must parse as a certificate; `parse` re-parses it itself, this checks
        // the fixture is sane.
        x509_parser::certificate::X509Certificate::from_der(der.as_ref())
            .expect("the fixture CA parses");

        // The fixture was created with a ten-year validity; a fixed instant inside that
        // window keeps the test independent of when it runs.
        let now = 1_800_000_000; // 2027-01-15
        let list = RevocationList::parse(CRL, der.as_ref(), now, "fixture")
            .expect("the fixture CRL must parse and verify");

        assert_eq!(list.len(), 1, "the fixture revokes exactly one certificate");
        // serial 0x1000
        assert!(
            list.is_revoked(&[0x10, 0x00]),
            "the listed serial must be reported as revoked"
        );
        assert!(
            !list.is_revoked(&[0x10, 0x01]),
            "an unlisted serial must not be reported as revoked"
        );
    }

    /// A CRL whose signature does not match the CA must be refused: otherwise a file
    /// dropped next to the service could revoke arbitrary devices.
    #[test]
    fn a_crl_signed_by_another_key_is_refused() {
        const CRL: &[u8] = include_bytes!("../tests/fixtures/test-crl.pem");
        const CA: &[u8] = include_bytes!("../tests/fixtures/test-ca.pem");

        // Flip a byte inside the signature region of the CRL.
        let mut tampered = pem_or_der(CRL).to_vec();
        let length = tampered.len();
        tampered[length - 5] ^= 0xff;

        use x509_parser::prelude::FromDer;
        let ca_der = pem_or_der(CA);
        x509_parser::certificate::X509Certificate::from_der(ca_der.as_ref()).expect("CA parses");

        let result = RevocationList::parse(&tampered, ca_der.as_ref(), 1_800_000_000, "x");
        assert!(
            result.is_err(),
            "a tampered CRL must not be accepted, got {result:?}"
        );
    }

    /// A list whose nextUpdate has passed is stale - and a stale list is a lie about
    /// reality, so it is refused rather than trusted.
    #[test]
    fn a_stale_crl_is_refused() {
        const CRL: &[u8] = include_bytes!("../tests/fixtures/test-crl.pem");
        const CA: &[u8] = include_bytes!("../tests/fixtures/test-ca.pem");
        use x509_parser::prelude::FromDer;
        let ca_der = pem_or_der(CA);
        x509_parser::certificate::X509Certificate::from_der(ca_der.as_ref()).expect("CA parses");

        // far beyond the ten-year window
        let result = RevocationList::parse(CRL, ca_der.as_ref(), 4_000_000_000, "x");
        assert!(
            matches!(&result, Err(message) if message.contains("expired")),
            "an expired CRL must be refused, got {result:?}"
        );
    }
}
