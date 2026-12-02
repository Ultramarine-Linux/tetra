//! Session revocation for the `users` module's `set_password` and `delete`
//! actions.
//!
//! Lives outside the feature-gated `users` module because any dispatcher can
//! opt into it, including ones with a stand-in `users` module.

use std::sync::Arc;

use crate::agent::AgentCommand;
use crate::auth::accounts::{Account, AccountSource};
use crate::auth::users::UserStore;
use crate::prelude::*;

/// Bumps an account's session epoch after a successful password change or
/// deletion. The epoch is persisted under the user store lock and checked on
/// every authenticated request, including by a daemon in another process.
pub(crate) struct SessionRevocation {
    users: UserStore,
    accounts: Arc<dyn AccountSource>,
}

/// An account whose sessions end once its command succeeds.
pub(crate) struct PendingRevocation<'a> {
    users: &'a UserStore,
    account: Account,
}

impl SessionRevocation {
    pub(crate) fn new(users: UserStore, accounts: Arc<dyn AccountSource>) -> Self {
        Self { users, accounts }
    }

    /// The revocation `command` needs, if any. Resolved before the module
    /// runs so the account still exists when `userdel` is about to remove it.
    pub(crate) fn prepare(&self, command: &AgentCommand) -> Result<Option<PendingRevocation<'_>>> {
        let revokes = command.module == "users"
            && matches!(command.action.as_str(), "set_password" | "delete")
            && command.payload.get("dry_run").and_then(Value::as_bool) != Some(true);
        if !revokes {
            return Ok(None);
        }
        // only the identity crosses module execution, never the
        // credential-bearing payload
        let Some(name) = command.payload.get("name").and_then(Value::as_str) else {
            return Ok(None);
        };
        Ok(self
            .accounts
            .by_name(name)?
            .map(|account| PendingRevocation {
                users: &self.users,
                account,
            }))
    }
}

impl PendingRevocation<'_> {
    pub(crate) fn commit(self) -> Result<()> {
        self.users
            .update(self.account.uid, &self.account.name, |record| {
                record.session_epoch = record
                    .session_epoch
                    .checked_add(1)
                    .context("session epoch exhausted")?;
                Ok(())
            })
            .context("account changed but session invalidation failed")
    }
}
