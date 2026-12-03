use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyAuthentication, PasskeyRegistration,
};

use super::sessions::ClientKind;

pub const CEREMONY_TTL: i64 = 300;

pub const DECOY_PURPOSE: &str = "passkey-decoy";

// for usernames that don't exist, can't log in or have no passkeys, we list a
// decoy derived from the username with the store key so it's stable across
// requests and restarts. it's shaped like a single platform passkey, so it
// hides users with exactly one. users with several keys can still be told
// apart by the list length and transports (and real credential IDs aren't
// secret in WebAuthn anyway)
#[must_use]
pub fn decoy_credential(seed: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "type": "public-key",
        "id": URL_SAFE_NO_PAD.encode(seed),
        "transports": ["internal", "hybrid"],
    })
}

#[must_use]
pub fn credential_id(passkey: &Passkey) -> String {
    URL_SAFE_NO_PAD.encode::<&[u8]>(passkey.cred_id().as_ref())
}

#[must_use]
pub fn credential_id_matches(passkey: &Passkey, cred_id: &[u8]) -> bool {
    AsRef::<[u8]>::as_ref(passkey.cred_id()) == cred_id
}

pub struct Registration {
    pub client: ClientKind,
    pub uid: u32,
    pub username: String,
    pub name: String,
    pub state: PasskeyRegistration,
}

pub struct Authentication {
    pub client: ClientKind,
    pub state: AuthenticationState,
}

pub enum AuthenticationState {
    Known {
        uid: u32,
        username: String,
        state: PasskeyAuthentication,
    },
    Discoverable(DiscoverableAuthentication),
}
