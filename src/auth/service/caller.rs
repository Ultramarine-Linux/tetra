//! What every request goes through: who is calling and what they may do.

use super::Caller;
use super::runtime::json_value;
use crate::auth::{
    api::ApiError,
    authz::{self, Principal},
    launcher::Viewer,
};
use crate::prelude::*;

impl Caller {
    pub(super) fn user(&self) -> Result<(u32, &str), ApiError> {
        match &self.principal {
            Principal::User { uid, username, .. } => Ok((*uid, username)),
            _ => Err(ApiError::forbidden("this operation needs a logged-in user")),
        }
    }

    pub(super) const fn is_admin(&self) -> bool {
        matches!(self.principal, Principal::User { admin: true, .. })
    }

    pub(super) fn require_admin(&self) -> Result<(), ApiError> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(ApiError::forbidden("this operation needs an administrator"))
        }
    }

    /// Check `module.action` against the authorization table.
    pub(super) fn authorize(&self, module: &str, action: &str) -> Result<(), ApiError> {
        if self.principal.allows(module, action) {
            return Ok(());
        }
        let reason = match (&self.principal, authz::requirement(module, action)) {
            (Principal::Setup, _) => "the setup session may only run OOBE operations".to_owned(),
            (_, authz::Requirement::Page(page, level)) => format!(
                "{module}.{action} needs {} permission on {}",
                json_value(&level).as_str().unwrap_or_default(),
                json_value(&page).as_str().unwrap_or_default()
            ),
            _ => format!("{module}.{action} is limited to administrators"),
        };
        Err(ApiError::forbidden(reason))
    }

    /// The caller as a launcher viewer, after checking `launcher.action`.
    pub(super) fn viewer(&self, action: &str) -> Result<Viewer, ApiError> {
        self.authorize("launcher", action)?;
        let (_, username) = self.user()?;
        Ok(Viewer {
            username: username.to_owned(),
            groups: self.groups.clone(),
            admin: self.is_admin(),
        })
    }

    pub(super) fn require_setup_or_admin(&self) -> Result<(), ApiError> {
        if self.is_admin() || self.principal == Principal::Setup {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "this operation needs the setup session or an administrator",
            ))
        }
    }
}
