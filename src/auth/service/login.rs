use std::sync::Arc;

use serde_json::json;
use webauthn_rs::prelude::{AuthenticationResult, Passkey, PublicKeyCredential};

use crate::{
    auth::{
        accounts::Account,
        api::{ApiError, ApiResult, ErrorCode},
        pam::{PamOutcome, PasswordBackend},
        passkey::{self, Authentication, AuthenticationState, CEREMONY_TTL},
        pending, recovery,
        sessions::{AuthMethod, ClientKind},
        throttle::doubling_backoff,
        totp,
        users::UserRecord,
    },
    prelude::*,
};

use super::{
    AuthService, PendingLogin, SECOND_FACTOR_ATTEMPTS, blocking, json_value, totp_purpose,
    user_owner,
};

const LOGIN_TTL: i64 = 300;
// wrong codes per account (across logins) before each attempt has to wait
const SECOND_FACTOR_FREE_FAILURES: u32 = 10;
const SECOND_FACTOR_MAX_BACKOFF: i64 = 900;

#[derive(Debug)]
pub(super) enum SecondFactorError {
    NeedsExactlyOneCode,
    Locked { retry_after: i64 },
    NotEnrolled,
    AlreadyEnrolled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordParams {
    username: String,
    password: String,
    #[serde(default)]
    remote_addr: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SecondFactorParams {
    pending: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasskeyBeginParams {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    remote_addr: Option<String>,
    #[serde(default)]
    conditional: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasskeyFinishParams {
    ceremony: String,
    credential: PublicKeyCredential,
    #[serde(default)]
    remote_addr: Option<String>,
}

impl AuthService {
    pub(super) async fn auth_password(&self, client: ClientKind, p: PasswordParams) -> ApiResult {
        let PasswordParams {
            username,
            password,
            remote_addr,
        } = p;
        if !plausible_username(&username) || password.is_empty() {
            return Err(ApiError::invalid_credentials());
        }
        let name = username.clone();
        let rhost = pending::client_ip(remote_addr.as_deref()).map(|ip| ip.to_string());
        let outcome = self
            .pam(move |passwords| passwords.authenticate(&name, &password, rhost.as_deref()))
            .await?;
        match &outcome {
            PamOutcome::Denied => {
                eprintln!("password login failed for `{username}`");
                return Err(ApiError::invalid_credentials());
            }
            PamOutcome::PasswordExpired | PamOutcome::Success => {}
            PamOutcome::Error(error) => {
                return Err(anyhow::anyhow!("PAM failed: {error}").into());
            }
        }
        let expired = outcome == PamOutcome::PasswordExpired;
        let this = self.clone();
        blocking(move || this.finish_password_login(client, &username, expired)).await?
    }

    fn finish_password_login(
        &self,
        client: ClientKind,
        username: &str,
        expired: bool,
    ) -> ApiResult {
        // eligibility is checked after PAM so failures take the same time
        // whether or not the account exists, and before reporting an expired
        // password so root (and other accounts that can never log in) don't
        // learn that a guess was right
        let Some(account) = self.eligible_by_name(username)? else {
            return Err(ApiError::invalid_credentials());
        };
        if expired {
            return Err(ApiError::new(
                ErrorCode::PasswordExpired,
                "the password has expired; change it on the console or over SSH",
            ));
        }
        let enrolled = self
            .record(account.uid, &account.name)?
            .is_some_and(|record| record.totp.is_some());
        if !enrolled {
            return self.issue_user_session(client, &account, AuthMethod::Password);
        }
        let now = self.now();
        let expires_at = now.saturating_add(LOGIN_TTL);
        let pending = self
            .inner
            .logins
            .insert(
                Some(&user_owner(account.uid)),
                PendingLogin {
                    client,
                    uid: account.uid,
                    username: account.name,
                },
                expires_at,
                now,
            )
            .ok_or_else(|| ApiError::rate_limited(LOGIN_TTL))?;
        Ok(json!({
            "status": "second_factor_required",
            "pending": pending,
            "methods": ["totp", "recovery_code"],
            "expires_at": expires_at,
        }))
    }

    async fn pam(
        &self,
        run: impl FnOnce(&dyn PasswordBackend) -> PamOutcome + Send + 'static,
    ) -> Result<PamOutcome, ApiError> {
        let _permit = self
            .inner
            .pam
            .acquire()
            .await
            .map_err(|error| anyhow::anyhow!(error))?;
        let passwords = Arc::clone(&self.inner.passwords);
        blocking(move || run(passwords.as_ref())).await
    }

    /* wrong TOTP codes are counted on the record across logins, so knowing the
     * password doesn't get you unlimited guesses at a 6-digit code. after
     * `SECOND_FACTOR_FREE_FAILURES` each attempt waits twice as long as the
     * last, up to `SECOND_FACTOR_MAX_BACKOFF`
     *
     * recovery codes (50 bits each) are too strong to guess, so they stay
     * usable during the wait. otherwise someone holding the password could
     * lock the real user out with it
     */
    pub(super) fn verify_second_factor(
        &self,
        record: &mut UserRecord,
        code: Option<&str>,
        recovery_code: Option<&str>,
    ) -> Result<Option<AuthMethod>> {
        let now = self.now();
        if code.is_some() && now < record.second_factor_retry_at {
            bail!(SecondFactorError::Locked {
                retry_after: record.second_factor_retry_at.saturating_sub(now),
            });
        }
        let method = self.check_second_factor(record, code, recovery_code, now)?;
        if method.is_some() {
            record.second_factor_failures = 0;
            record.second_factor_retry_at = 0;
        } else if code.is_some() {
            record.second_factor_failures = record.second_factor_failures.saturating_add(1);
            if let Some(excess) = record
                .second_factor_failures
                .checked_sub(SECOND_FACTOR_FREE_FAILURES)
            {
                record.second_factor_retry_at =
                    now.saturating_add(doubling_backoff(excess, 1, SECOND_FACTOR_MAX_BACKOFF));
            }
        }
        Ok(method)
    }

    fn check_second_factor(
        &self,
        record: &mut UserRecord,
        code: Option<&str>,
        recovery_code: Option<&str>,
        now: i64,
    ) -> Result<Option<AuthMethod>> {
        match (code, recovery_code) {
            (Some(code), None) => {
                let Some(totp_record) = record.totp.as_mut() else {
                    return Ok(None);
                };
                let key = self.key()?;
                let secret = key.decrypt(&totp_purpose(record.uid), &totp_record.secret)?;
                Ok(
                    totp::verify(&secret, code, now, totp_record.last_step).map(|step| {
                        totp_record.last_step = Some(step);
                        AuthMethod::PasswordTotp
                    }),
                )
            }
            (None, Some(recovery_code)) => Ok((record.totp.is_some()
                && recovery::redeem(&mut record.recovery_codes, recovery_code, now))
            .then_some(AuthMethod::PasswordRecoveryCode)),
            _ => bail!(SecondFactorError::NeedsExactlyOneCode),
        }
    }

    pub(super) fn auth_second_factor(
        &self,
        client: ClientKind,
        p: &SecondFactorParams,
    ) -> ApiResult {
        let now = self.now();
        let Some(mut login) = self.inner.logins.take_attempt(&p.pending, now) else {
            return Err(ApiError::new(
                ErrorCode::InvalidCredentials,
                "the login has expired; enter the password again",
            ));
        };
        if login.client != client {
            return Err(ApiError::invalid_credentials());
        }
        let Some(account) = self.eligible_by_uid(login.uid, &login.username)? else {
            return Err(ApiError::invalid_credentials());
        };
        let verified = self
            .inner
            .users
            .update(login.uid, &login.username, |record| {
                self.verify_second_factor(record, p.code.as_deref(), p.recovery_code.as_deref())
            });
        let error = match verified {
            Ok(Some(method)) => return self.issue_user_session(client, &account, method),
            Ok(None) => {
                eprintln!("second factor failed for `{}`", login.username);
                login.failed();
                ApiError::invalid_credentials()
            }
            Err(error) => second_factor_error(error),
        };
        // the same login can be retried unless its attempts are used up or
        // Tetra itself failed
        if error.code != ErrorCode::Internal {
            self.inner.logins.retry(login, SECOND_FACTOR_ATTEMPTS, now);
        }
        Err(error)
    }

    pub(super) fn auth_passkey_begin(
        &self,
        client: ClientKind,
        p: &PasskeyBeginParams,
    ) -> ApiResult {
        let webauthn = self.webauthn()?;
        let known = match p.username.as_deref() {
            Some(name) => self.eligible_by_name(name)?.and_then(|account| {
                // a store error takes the decoy path like an unknown user, but
                // still gets logged
                let record = self
                    .record(account.uid, &account.name)
                    .inspect_err(|error| {
                        eprintln!("passkey login for `{}`: {}", account.name, error.message);
                    })
                    .ok()??;
                (!record.passkeys.is_empty()).then_some((account, record))
            }),
            None => None,
        };
        let (options, state) = if let Some((account, record)) = known {
            let keys: Vec<Passkey> = record.passkeys.iter().map(|p| p.passkey.clone()).collect();
            let (options, state) = webauthn
                .start_passkey_authentication(&keys)
                .map_err(|error| anyhow::anyhow!("webauthn: {error}"))?;
            let state = AuthenticationState::Known {
                uid: account.uid,
                username: account.name,
                state,
            };
            (options, state)
        } else {
            let (mut options, state) = webauthn
                .start_discoverable_authentication()
                .map_err(|error| anyhow::anyhow!("webauthn: {error}"))?;
            if p.username.is_some() || !p.conditional {
                options.mediation = None;
            }
            (options, AuthenticationState::Discoverable(state))
        };
        let mut options = json_value(&options);
        if let (Some(name), AuthenticationState::Discoverable(_)) = (p.username.as_deref(), &state)
        {
            // answer like a user with one passkey so the response doesn't leak
            // whether `name` exists or has passkeys. no authenticator holds the
            // decoy, so the ceremony can't complete
            let seed = self
                .key()?
                .keyed_hash(passkey::DECOY_PURPOSE, name.as_bytes());
            options["publicKey"]["allowCredentials"] =
                Value::Array(vec![passkey::decoy_credential(&seed)]);
        }
        let now = self.now();
        let expires_at = now.saturating_add(CEREMONY_TTL);
        let ceremony = self
            .inner
            .authentications
            .insert(
                pending::source_owner(p.remote_addr.as_deref()).as_deref(),
                Authentication { client, state },
                expires_at,
                now,
            )
            .ok_or_else(|| ApiError::rate_limited(CEREMONY_TTL))?;
        Ok(json!({ "ceremony": ceremony, "options": options, "expires_at": expires_at }))
    }

    pub(super) async fn auth_passkey_finish(
        &self,
        client: ClientKind,
        p: PasskeyFinishParams,
    ) -> ApiResult {
        let now = self.now();
        let remote_addr = p.remote_addr.clone();
        let this = self.clone();
        let (account, uid, username, result) =
            blocking(move || this.identify_passkey(client, &p, now)).await??;
        let name = account.name.clone();
        let rhost = pending::client_ip(remote_addr.as_deref()).map(|ip| ip.to_string());
        let outcome = self
            .pam(move |passwords| passwords.check_account(&name, rhost.as_deref()))
            .await?;
        match outcome {
            // an expired password doesn't stop a passwordless login
            PamOutcome::Success | PamOutcome::PasswordExpired => {}
            PamOutcome::Denied => {
                eprintln!("passkey login refused by PAM account stack for `{username}`");
                return Err(ApiError::invalid_credentials());
            }
            PamOutcome::Error(error) => return Err(anyhow::anyhow!("PAM failed: {error}").into()),
        }
        let this = self.clone();
        blocking(move || this.finish_passkey_login(client, &account, uid, &username, &result, now))
            .await?
    }

    fn identify_passkey(
        &self,
        client: ClientKind,
        p: &PasskeyFinishParams,
        now: i64,
    ) -> Result<(Account, u32, String, AuthenticationResult), ApiError> {
        let webauthn = self.webauthn()?;
        let Some(ceremony) = self
            .inner
            .authentications
            .take(&p.ceremony, now)
            .filter(|ceremony| ceremony.client == client)
        else {
            return Err(ApiError::invalid_credentials());
        };
        let failed = |error: webauthn_rs::prelude::WebauthnError| {
            eprintln!("passkey login failed: {error}");
            ApiError::invalid_credentials()
        };
        let (uid, username, result) = match ceremony.state {
            AuthenticationState::Known {
                uid,
                username,
                state,
            } => {
                let result = webauthn
                    .finish_passkey_authentication(&p.credential, &state)
                    .map_err(failed)?;
                (uid, username, result)
            }
            AuthenticationState::Discoverable(state) => {
                let (handle, cred_id) = webauthn
                    .identify_discoverable_authentication(&p.credential)
                    .map_err(failed)?;
                let Some(record) = self
                    .inner
                    .users
                    .all()?
                    .into_iter()
                    .find(|record| record.webauthn_id == Some(handle))
                else {
                    return Err(ApiError::invalid_credentials());
                };
                let Some(stored) = record
                    .passkeys
                    .iter()
                    .find(|stored| passkey::credential_id_matches(&stored.passkey, cred_id))
                else {
                    return Err(ApiError::invalid_credentials());
                };
                let result = webauthn
                    .finish_discoverable_authentication_v2(&p.credential, state, &stored.passkey)
                    .map_err(failed)?;
                (record.uid, record.username, result)
            }
        };

        // a passkey proves who the user is, not that the account may still log
        // in, so check eligibility here (the caller runs PAM's account stack)
        let Some(account) = self.eligible_by_uid(uid, &username)? else {
            return Err(ApiError::invalid_credentials());
        };
        Ok((account, uid, username, result))
    }

    fn finish_passkey_login(
        &self,
        client: ClientKind,
        account: &Account,
        uid: u32,
        username: &str,
        result: &AuthenticationResult,
        now: i64,
    ) -> ApiResult {
        let updated = self.inner.users.update(uid, username, |record| {
            let stored = record
                .passkeys
                .iter_mut()
                .find(|stored| stored.passkey.cred_id() == result.cred_id())
                .context("the passkey was removed")?;
            stored.passkey.update_credential(result);
            stored.last_used_at = Some(now);
            Ok(())
        });
        if let Err(error) = updated {
            eprintln!("passkey login for `{username}` failed: {error:#}");
            return Err(ApiError::invalid_credentials());
        }
        self.issue_user_session(client, account, AuthMethod::Passkey)
    }
}

// control characters would also let a caller forge lines in the journal
fn plausible_username(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

impl std::fmt::Display for SecondFactorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NeedsExactlyOneCode => {
                f.write_str("pass exactly one of `code` or `recovery_code`")
            }
            Self::Locked { retry_after } => {
                write!(f, "too many wrong codes; retry in {retry_after} seconds")
            }
            Self::NotEnrolled => f.write_str("TOTP is not enrolled"),
            Self::AlreadyEnrolled => f.write_str("TOTP is already enrolled; disable it first"),
        }
    }
}

impl std::error::Error for SecondFactorError {}

pub(super) fn second_factor_error(error: anyhow::Error) -> ApiError {
    match error.downcast::<SecondFactorError>() {
        Ok(SecondFactorError::Locked { retry_after }) => ApiError::rate_limited(retry_after),
        Ok(error @ SecondFactorError::NeedsExactlyOneCode) => ApiError::bad_request(error),
        Ok(error @ SecondFactorError::NotEnrolled) => {
            ApiError::new(ErrorCode::NotFound, error.to_string())
        }
        Ok(error @ SecondFactorError::AlreadyEnrolled) => {
            ApiError::new(ErrorCode::Conflict, error.to_string())
        }
        Err(error) => error.into(),
    }
}

impl std::fmt::Debug for PasswordParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordParams")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}
