use std::sync::Arc;

use crate::agent::AgentCommand;
use crate::auth::accounts::{Account, AccountSource};
use crate::auth::users::UserStore;
use crate::prelude::*;

pub(crate) struct SessionRevocation {
    users: UserStore,
    accounts: Arc<dyn AccountSource>,
}

pub(crate) struct PendingRevocation<'a> {
    users: &'a UserStore,
    account: Account,
}

impl SessionRevocation {
    pub(crate) fn new(users: UserStore, accounts: Arc<dyn AccountSource>) -> Self {
        Self { users, accounts }
    }

    pub(crate) fn prepare(&self, command: &AgentCommand) -> Result<Option<PendingRevocation<'_>>> {
        let revokes = command.module == "users"
            && matches!(command.action.as_str(), "set_password" | "delete")
            && command.payload.get("dry_run").and_then(Value::as_bool) != Some(true);
        if !revokes {
            return Ok(None);
        }
        // only the name crosses module execution, never the payload with the credential in it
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
