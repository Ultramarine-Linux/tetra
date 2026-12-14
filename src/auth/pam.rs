use pam_client::{Context, ErrorCode, Flag, conv_mock, conv_null};

use crate::prelude::*;

pub const DEFAULT_SERVICE: &str = "ultramarine-dashboard";
// the dashboard gets its own faillock tally so wrong dashboard passwords
// never lock out console or SSH logins
pub const FAILLOCK_DIR: &str = "faillock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PamOutcome {
    Success,
    // wrong password, unknown user, faillock and account denials all look the
    // same on purpose
    Denied,
    PasswordExpired,
    Error(String),
}

// PAM calls block (and pam_unix delays failures on purpose), so run these on
// the blocking pool.
//
// passkey logins only run `check_account`, which has no pam_faillock. expiry
// and /etc/nologin still apply there, a password lockout doesn't
pub trait PasswordBackend: Send + Sync {
    fn authenticate(&self, username: &str, password: &str, rhost: Option<&str>) -> PamOutcome;
    fn check_account(&self, username: &str, rhost: Option<&str>) -> PamOutcome;
}

#[derive(Debug, Clone)]
pub struct LibPam {
    pub service: String,
}

impl Default for LibPam {
    fn default() -> Self {
        Self {
            service: DEFAULT_SERVICE.to_owned(),
        }
    }
}

fn outcome(result: Result<(), pam_client::Error>) -> PamOutcome {
    match result {
        Ok(()) => PamOutcome::Success,
        Err(error) => match error.code() {
            ErrorCode::NEW_AUTHTOK_REQD | ErrorCode::AUTHTOK_EXPIRED => PamOutcome::PasswordExpired,
            ErrorCode::AUTH_ERR
            | ErrorCode::USER_UNKNOWN
            | ErrorCode::MAXTRIES
            | ErrorCode::PERM_DENIED
            | ErrorCode::ACCT_EXPIRED
            | ErrorCode::CRED_INSUFFICIENT
            | ErrorCode::AUTHINFO_UNAVAIL => PamOutcome::Denied,
            _ => PamOutcome::Error(error.to_string()),
        },
    }
}

impl LibPam {
    fn context<C: pam_client::ConversationHandler>(
        &self,
        username: &str,
        rhost: Option<&str>,
        conversation: C,
    ) -> Result<Context<C>, PamOutcome> {
        let error = |error: pam_client::Error| PamOutcome::Error(error.to_string());
        let mut context =
            Context::new(&self.service, Some(username), conversation).map_err(error)?;
        context.set_rhost(rhost).map_err(error)?;
        Ok(context)
    }
}

impl PasswordBackend for LibPam {
    fn authenticate(&self, username: &str, password: &str, rhost: Option<&str>) -> PamOutcome {
        let conversation = conv_mock::Conversation::with_credentials(username, password);
        let mut context = match self.context(username, rhost, conversation) {
            Ok(context) => context,
            Err(outcome) => return outcome,
        };
        match outcome(context.authenticate(Flag::DISALLOW_NULL_AUTHTOK)) {
            PamOutcome::Success => outcome(context.acct_mgmt(Flag::DISALLOW_NULL_AUTHTOK)),
            other => other,
        }
    }

    fn check_account(&self, username: &str, rhost: Option<&str>) -> PamOutcome {
        let mut context = match self.context(username, rhost, conv_null::Conversation::new()) {
            Ok(context) => context,
            Err(outcome) => return outcome,
        };
        outcome(context.acct_mgmt(Flag::NONE))
    }
}

#[cfg(test)]
mod tests {
    use super::FAILLOCK_DIR;

    #[test]
    fn pam_service_file_uses_faillock_around_pam_unix() {
        let file = include_str!("../../pam/ultramarine-dashboard");
        let tally = format!("dir=/var/lib/tetra/{FAILLOCK_DIR}");
        for line in file.lines().filter(|line| line.contains("pam_faillock.so")) {
            assert!(
                line.starts_with("auth") && line.contains(&tally),
                "`{line}` must be in the auth stack and use {tally}"
            );
        }
        let auth: Vec<_> = file
            .lines()
            .filter(|line| line.starts_with("auth"))
            .collect();
        let position = |needle: &str| auth.iter().position(|line| line.contains(needle));
        let preauth = position("pam_faillock.so preauth").unwrap();
        let unix = position("pam_unix.so").unwrap();
        let authfail = position("pam_faillock.so authfail").unwrap();
        assert!(preauth < unix && unix < authfail);
        assert!(!file.contains("nullok"), "empty passwords must not log in");
        assert!(
            file.lines()
                .any(|line| line.starts_with("account") && line.contains("pam_unix.so"))
        );
    }
}
