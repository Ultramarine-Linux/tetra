//! Passkey (WebAuthn) ceremony state.
//!
//! The browser runs the WebAuthn ceremony and the dashboard relays JSON both
//! ways; Tetra creates every challenge, keeps the matching state in memory
//! (never on disk, never in the dashboard) and verifies the result. Ceremony
//! state is single-use and expires after [`CEREMONY_TTL`] seconds.
//!
//! Passkeys are registered as discoverable credentials where the
//! authenticator can store one (`residentKey: "preferred"`), so the primary
//! login is usernameless: without a username Tetra issues a
//! discoverable-credential challenge, usable with autofill (conditional
//! mediation), and identifies the user from the credential's user handle.
//!
//! Username-first login is the fallback for keys that could not store a
//! discoverable credential: with a username Tetra asks for that user's
//! registered credentials. For a username that does not exist, may not log in
//! or has no passkeys, it lists a decoy credential derived from the username
//! with the store key instead, which stays the same across requests and
//! restarts. The decoy looks like a single platform passkey, so it hides users
//! that have one; a user with several passkeys or security keys can still be
//! told apart by the list's length and transports. (The real credential IDs
//! of a user with passkeys are visible to anyone who knows the username;
//! WebAuthn does not treat them as secret.)
//!
//! Pending ceremonies are limited per owner (the browser's address for
//! logins, the user for registrations): a new one replaces the owner's oldest
//! once [`MAX_PER_OWNER`] are pending, so one source cannot fill the shared
//! [`MAX_PENDING`] limit and block everyone else. Logins without a usable
//! address only count against [`MAX_PENDING`].
//!
//! [`MAX_PER_OWNER`]: super::pending::MAX_PER_OWNER
//! [`MAX_PENDING`]: super::pending::MAX_PENDING

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyAuthentication, PasskeyRegistration,
};

use super::sessions::ClientKind;

/// Seconds a ceremony may take.
pub const CEREMONY_TTL: i64 = 300;

/// [`super::seal::StoreKey::keyed_hash`] purpose for decoy credentials.
pub const DECOY_PURPOSE: &str = "passkey-decoy";

/// A credential descriptor (as in `allowCredentials`) for a credential that
/// does not exist, derived from `seed`. Shaped like a platform passkey's.
#[must_use]
pub fn decoy_credential(seed: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "type": "public-key",
        "id": URL_SAFE_NO_PAD.encode(seed),
        "transports": ["internal", "hybrid"],
    })
}

/// Base64url form of a credential ID, as stored and shown.
#[must_use]
pub fn credential_id(passkey: &Passkey) -> String {
    URL_SAFE_NO_PAD.encode(passkey.cred_id().as_ref())
}

/// A pending registration for a logged-in user.
pub struct Registration {
    pub client: ClientKind,
    pub uid: u32,
    pub username: String,
    pub name: String,
    pub state: PasskeyRegistration,
}

/// A pending login.
pub struct Authentication {
    pub client: ClientKind,
    pub state: AuthenticationState,
}

pub enum AuthenticationState {
    /// Username-first: the user is known from the start.
    Known {
        uid: u32,
        username: String,
        state: PasskeyAuthentication,
    },
    /// Discoverable: the user comes from the credential's user handle.
    Discoverable(DiscoverableAuthentication),
}
