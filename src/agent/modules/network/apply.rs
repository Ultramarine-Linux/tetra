// the rollback lives in a NetworkManager checkpoint, so it still happens if Tetra dies mid-change.
// Tetra still has to finish it though: a checkpoint doesn't cover a profile that wasn't active,
// and NetworkManager drops checkpoints when it restarts. so the pending change is also kept in
// PENDING_STATE and Tetra puts the old keyfile back itself. when there's no checkpoint at all (no
// D-Bus, or something else already holds one on the device) Tetra rolls back on its own timer

use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rand::RngExt as _;
use sha2::{Digest as _, Sha256};

use super::{
    certs,
    paths::{read_keyfile, remove_keyfile, write_keyfile},
};
use serde_json::json;

use crate::agent::module_support::unix_now;
use crate::auth::store::{self, Extra, Header, Record};
use crate::prelude::*;

pub(super) const ROLLBACK_AFTER: Duration = Duration::from_secs(60);

pub(super) const PENDING_STATE: &str = "/var/lib/tetra/network/pending.json";

// gives NetworkManager's rollback a head start so the two don't race
const ROLLBACK_GRACE: Duration = Duration::from_secs(5);

const SETTLE_TIMEOUT: Duration = Duration::from_secs(10);
const SETTLE_POLL: Duration = Duration::from_millis(500);

// a trait so safe apply can be tested without NetworkManager
pub(super) trait NetworkHost: Send + Sync {
    fn routable_addresses(&self, interface: &str) -> Result<Vec<IpAddr>>;
    fn default_gateways(&self, interface: &str) -> Result<Vec<IpAddr>>;
    fn active_connection(&self, interface: &str) -> Option<String>;
    fn relabel(&self, path: &Path) -> Result<()>;
    fn load(&self, path: &Path) -> Result<()>;
    fn activate(&self, uuid: &str) -> Result<()>;
    fn deactivate(&self, uuid: &str) -> Result<()>;
    fn delete(&self, uuid: &str) -> Result<()>;
    fn checkpoint_create(&self, interface: &str, timeout: Duration) -> Result<String>;
    fn checkpoint_adjust(&self, checkpoint: &str, timeout: Duration) -> Result<()>;
    fn checkpoint_destroy(&self, checkpoint: &str) -> Result<()>;
    fn checkpoint_rollback(&self, checkpoint: &str) -> Result<()>;
    fn checkpoints(&self) -> Result<Vec<String>>;
}

#[derive(Debug, Clone, Default)]
struct Reach {
    addresses: Vec<IpAddr>,
    gateways: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
struct Pending {
    token: String,
    rollback_at: Instant,
    // `None` when Tetra has to roll back by itself
    checkpoint: Option<String>,
    interface: String,
    path: PathBuf,
    uuid: String,
    previous: Option<Vec<u8>>,
    previously_active: Option<String>,
    certs: Option<PathBuf>,
    // tells us whether NetworkManager's rollback rewrote the keyfile
    written: String,
}

// holds the previous keyfile, secrets included, so it's 0600 root only like the keyfile itself
#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    #[serde(flatten)]
    header: Header,
    token: String,
    rollback_at: u64,
    #[serde(default)]
    checkpoint: Option<String>,
    interface: String,
    path: PathBuf,
    uuid: String,
    #[serde(default)]
    previous: Option<String>,
    #[serde(default)]
    previously_active: Option<String>,
    #[serde(default)]
    certs: Option<PathBuf>,
    written: String,
    #[serde(flatten)]
    extra: Extra,
}

#[derive(Debug, Clone)]
pub(super) struct Change<'a> {
    pub interface: &'a str,
    pub path: &'a Path,
    pub uuid: &'a str,
    pub contents: &'a [u8],
    pub certs: Option<&'a Path>,
    pub pem_files: &'a [certs::PemFile],
}

struct Shared {
    host: Arc<dyn NetworkHost>,
    pending: Mutex<Option<Pending>>,
    state: PathBuf,
}

pub(super) struct SafeApply {
    shared: Arc<Shared>,
    // read on first use bc construction must not touch the host
    recovered: AtomicBool,
    rollback_after: Duration,
    settle_timeout: Duration,
    grace: Duration,
}

impl Reach {
    // a kept address alone doesn't help a remote admin whose packets
    // go through a gateway the change dropped (a manual profile
    // without one, or a typo'd one), so gateways have to survive too
    fn kept_in(&self, now: &Self) -> bool {
        now.addresses
            .iter()
            .any(|address| self.addresses.contains(address))
            && (self.gateways.is_empty()
                || now
                    .gateways
                    .iter()
                    .any(|gateway| self.gateways.contains(gateway)))
    }
}

impl Pending {
    const fn rollback_by(&self) -> &'static str {
        if self.checkpoint.is_some() {
            "networkmanager"
        } else {
            "tetra"
        }
    }

    fn shown(&self) -> Value {
        json!({
            "confirmation_token": self.token,
            "interface": self.interface,
            "path": self.path,
            "rollback_in_seconds": self.rollback_at.saturating_duration_since(Instant::now()).as_secs(),
            "rollback_by": self.rollback_by(),
            "checkpoint": self.checkpoint,
        })
    }
}

impl Record for Saved {
    fn header(&self) -> &Header {
        &self.header
    }
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }
}

impl From<&Pending> for Saved {
    fn from(change: &Pending) -> Self {
        let remaining = change.rollback_at.saturating_duration_since(Instant::now());
        Self {
            header: Header::default(),
            token: change.token.clone(),
            rollback_at: unix_now().saturating_add(remaining.as_secs()),
            checkpoint: change.checkpoint.clone(),
            interface: change.interface.clone(),
            path: change.path.clone(),
            uuid: change.uuid.clone(),
            previous: change
                .previous
                .as_ref()
                .map(|previous| STANDARD.encode(previous)),
            previously_active: change.previously_active.clone(),
            certs: change.certs.clone(),
            written: change.written.clone(),
            extra: Extra::new(),
        }
    }
}

impl TryFrom<Saved> for Pending {
    type Error = anyhow::Error;

    fn try_from(saved: Saved) -> Result<Self> {
        let remaining = Duration::from_secs(saved.rollback_at.saturating_sub(unix_now()));
        Ok(Self {
            token: saved.token,
            rollback_at: Instant::now()
                .checked_add(remaining)
                .unwrap_or_else(Instant::now),
            checkpoint: saved.checkpoint,
            interface: saved.interface,
            path: saved.path,
            uuid: saved.uuid,
            previous: saved
                .previous
                .map(|previous| STANDARD.decode(previous))
                .transpose()
                .context("the previous keyfile is not valid base64")?,
            previously_active: saved.previously_active,
            certs: saved.certs,
            written: saved.written,
        })
    }
}

impl Shared {
    // a failure here only costs recovery after a restart, so it just gets logged
    fn save(&self, change: &Pending) {
        if let Err(error) = store::write(&self.state, &mut Saved::from(change)) {
            eprintln!(
                "warning: failed to record the pending network change in `{}`; a Tetra restart \
                 will lose its token: {error:#}",
                self.state.display()
            );
        }
    }

    fn forget(&self) {
        if let Err(error) = store::remove(&self.state) {
            eprintln!("failed to remove `{}`: {error:#}", self.state.display());
        }
    }

    // an unreadable record gets logged and removed.
    // NetworkManager still holds its checkpoint if it had one
    fn load(&self) -> Option<Pending> {
        let loaded = store::read::<Saved>(&self.state)
            .and_then(|saved| saved.map(Pending::try_from).transpose());
        loaded.unwrap_or_else(|error| {
            eprintln!(
                "discarding the pending network change in `{}`: {error:#}",
                self.state.display()
            );
            self.forget();
            None
        })
    }

    // forget it whether or not undoing worked, a stale
    // record would roll back a later change after a restart
    fn roll_back(&self, change: &Pending) -> Result<()> {
        let result = roll_back(self.host.as_ref(), change);
        prune_certs(&change.path, change.certs.as_deref());
        self.forget();
        result
    }
}

impl SafeApply {
    #[must_use]
    pub(super) fn new(host: Arc<dyn NetworkHost>) -> Self {
        Self::with_state(host, PathBuf::from(PENDING_STATE))
    }

    #[must_use]
    pub(super) fn with_state(host: Arc<dyn NetworkHost>, state: PathBuf) -> Self {
        Self::with_timing(host, state, ROLLBACK_AFTER, SETTLE_TIMEOUT, ROLLBACK_GRACE)
    }

    fn with_timing(
        host: Arc<dyn NetworkHost>,
        state: PathBuf,
        rollback_after: Duration,
        settle_timeout: Duration,
        grace: Duration,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                host,
                pending: Mutex::default(),
                state,
            }),
            recovered: AtomicBool::new(false),
            rollback_after,
            settle_timeout,
            grace,
        }
    }

    fn host(&self) -> &dyn NetworkHost {
        self.shared.host.as_ref()
    }

    fn lock_pending(&self) -> MutexGuard<'_, Option<Pending>> {
        let mut pending = lock(&self.shared.pending);
        if !self.recovered.swap(true, Ordering::AcqRel)
            && pending.is_none()
            && let Some(change) = self.shared.load()
        {
            eprintln!(
                "recovered the network change to `{}` awaiting confirmation",
                change.path.display()
            );
            self.arm_rollback(change.token.clone(), self.timer_delay(&change));
            *pending = Some(change);
        }
        pending
    }

    pub(super) fn recover(&self) {
        drop(self.lock_pending());
    }

    // activation failures don't error. they're reported in the response and covered by the rollback
    pub(super) fn apply(&self, change: &Change<'_>) -> Result<Value> {
        self.apply_with(change, false)
    }

    pub(super) fn apply_or_revert(&self, change: &Change<'_>) -> Result<Value> {
        self.apply_with(change, true)
    }

    fn apply_with(&self, change: &Change<'_>, revert_on_failure: bool) -> Result<Value> {
        // held until the change is applied. certs only get written and pruned under this lock, so a
        // rollback or confirm settling meanwhile can't remove files a new keyfile is about to name
        let mut pending = self.lock_pending();
        ensure!(
            pending.is_none(),
            "another network change is awaiting confirmation; confirm it or wait for it to roll back"
        );

        let before = self.reach(change.interface)?;
        let mut undo = Pending {
            token: random_token(),
            rollback_at: after(self.rollback_after),
            checkpoint: None,
            interface: change.interface.to_owned(),
            path: change.path.to_path_buf(),
            uuid: change.uuid.to_owned(),
            previous: read_keyfile(change.path)?,
            previously_active: self.host().active_connection(change.interface),
            certs: change.certs.map(Path::to_path_buf),
            written: digest(change.contents),
        };

        let created = Instant::now();
        self.arm_checkpoint(&mut undo);

        if let Err(error) = self.store(change) {
            // the new keyfile may already be in place (say its relabel failed). put the old
            // one back before pruning so the certs the still-loaded profile names are kept
            if let Err(restore_error) = restore_keyfile(self.host(), &undo) {
                eprintln!(
                    "failed to restore `{}` after a failed write: {restore_error:#}",
                    change.path.display()
                );
            }
            prune_certs(change.path, change.certs);
            self.discard_checkpoint(&undo);
            self.shared.forget();
            return Err(error);
        }
        let activation = self
            .host()
            .load(change.path)
            .and_then(|()| self.host().activate(change.uuid));

        let kept = if revert_on_failure && activation.is_err() {
            None
        } else {
            self.wait_for_any(change.interface, &before)
        };
        let cut_off = kept.is_none() && !before.addresses.is_empty();

        // a profile that failed to activate and cut the host off has nothing
        // to confirm, so undo it now instead of after `rollback_after`
        if (revert_on_failure || cut_off)
            && let Err(error) = activation
        {
            let undone = self.shared.roll_back(&undo);
            return Err(match undone {
                Ok(()) => error.context("activation failed; the change was undone"),
                Err(undo_error) => error.context(format!(
                    "activation failed, and undoing the change failed too ({undo_error:#})"
                )),
            });
        }
        let activation_error = activation.err().map(|error| format!("{error:#}"));
        let after_change = kept.unwrap_or_default();

        if !cut_off && self.commit(&undo, created)? {
            self.shared.forget();
            prune_certs(change.path, change.certs);
            return Ok(json!({
                "path": change.path,
                "applied": true,
                "activation_error": activation_error,
                "confirmation_required": false,
                "addresses_before": before.addresses,
                "addresses_after": after_change.addresses,
                "gateways_before": before.gateways,
                "gateways_after": after_change.gateways,
            }));
        }

        // give the caller the full time to confirm, counted from now
        undo.rollback_at = after(self.rollback_after);
        if let Some(checkpoint) = &undo.checkpoint
            && let Err(error) = self
                .host()
                .checkpoint_adjust(checkpoint, self.rollback_after)
        {
            eprintln!("failed to extend NetworkManager checkpoint {checkpoint}: {error:#}");
            undo.rollback_at = created
                .checked_add(self.rollback_after)
                .unwrap_or(undo.rollback_at);
        }
        self.shared.save(&undo);
        let response = json!({
            "path": change.path,
            "applied": true,
            "activation_error": activation_error,
            "confirmation_required": true,
            "confirmation_token": undo.token,
            "rollback_in_seconds": undo.rollback_at.saturating_duration_since(Instant::now()).as_secs(),
            "rollback_by": undo.rollback_by(),
            "checkpoint": undo.checkpoint,
            "addresses_before": before.addresses,
            "addresses_after": after_change.addresses,
            "gateways_before": before.gateways,
            "gateways_after": after_change.gateways,
        });
        self.arm_rollback(undo.token.clone(), self.timer_delay(&undo));
        *pending = Some(undo);
        drop(pending);
        crate::agent::host::NETWORK_CHANGED.notify_one();
        Ok(response)
    }

    // armed before anything changes so if Tetra dies from here on NetworkManager
    // still undoes it and the next Tetra finishes the job. applying takes way
    // under `rollback_after` (activation waits 30s max, settling 10) and a
    // change that needs confirming gets the full time again afterwards
    fn arm_checkpoint(&self, change: &mut Pending) {
        match self
            .host()
            .checkpoint_create(&change.interface, self.rollback_after)
        {
            Ok(checkpoint) => change.checkpoint = Some(checkpoint),
            Err(error) => eprintln!(
                "warning: no NetworkManager checkpoint for {} ({error:#}); Tetra will roll the \
                 change back by itself if needed, which a NetworkManager or Tetra failure can \
                 interrupt",
                change.interface
            ),
        }
        self.shared.save(change);
    }

    // `Ok(false)` means the checkpoint couldn't be destroyed and
    // might still roll back, so the change needs confirming after all
    fn commit(&self, change: &Pending, created: Instant) -> Result<bool> {
        let Some(checkpoint) = &change.checkpoint else {
            return Ok(true);
        };
        let Err(error) = self.host().checkpoint_destroy(checkpoint) else {
            return Ok(true);
        };
        if !self.checkpoint_gone(checkpoint) {
            eprintln!(
                "failed to destroy NetworkManager checkpoint {checkpoint}; the change needs \
                 confirmation: {error:#}"
            );
            return Ok(false);
        }
        if created.elapsed() < self.rollback_after {
            // NetworkManager restarted or some other tool
            // destroyed it, nothing will roll the change back
            eprintln!("NetworkManager checkpoint {checkpoint} is gone; keeping the change");
            return Ok(true);
        }
        let undone = self.shared.roll_back(change);
        let error = error.context("NetworkManager rolled the change back before it settled");
        Err(match undone {
            Ok(()) => error,
            Err(undo_error) => error.context(format!("and undoing it failed ({undo_error:#})")),
        })
    }

    // `false` when we can't tell
    fn checkpoint_gone(&self, checkpoint: &str) -> bool {
        self.host()
            .checkpoints()
            .is_ok_and(|checkpoints| !checkpoints.iter().any(|held| held == checkpoint))
    }

    fn discard_checkpoint(&self, change: &Pending) {
        if let Some(checkpoint) = &change.checkpoint
            && let Err(error) = self.host().checkpoint_destroy(checkpoint)
        {
            eprintln!("failed to destroy NetworkManager checkpoint {checkpoint}: {error:#}");
        }
    }

    fn reach(&self, interface: &str) -> Result<Reach> {
        Ok(Reach {
            addresses: self.host().routable_addresses(interface)?,
            gateways: self.host().default_gateways(interface)?,
        })
    }

    // the response carrying the token often gets lost
    // bc the change cut the connection it went out on
    #[must_use]
    pub(super) fn pending(&self) -> Value {
        json!({ "pending": self.lock_pending().as_ref().map(Pending::shown) })
    }

    fn store(&self, change: &Change<'_>) -> Result<()> {
        for path in certs::write(change.pem_files)? {
            self.host().relabel(&path)?;
        }
        write_keyfile(change.path, change.contents)?;
        self.host().relabel(change.path)
    }

    // a pending change's rollback would overwrite the edit with the keyfile from before that change
    pub(super) fn ensure_settled(&self, path: &Path) -> Result<()> {
        ensure!(
            self.lock_pending()
                .as_ref()
                .is_none_or(|change| change.path != path),
            "`{}` has a network change awaiting confirmation; confirm it or wait for it to roll back",
            path.display()
        );
        Ok(())
    }

    pub(super) fn confirm(&self, token: &str) -> Result<Value> {
        let mut pending = self.lock_pending();
        let change = pending
            .take_if(|change| change.token == token)
            .context("no network change is awaiting confirmation with that token")?;
        if let Some(checkpoint) = change.checkpoint.clone()
            && let Err(error) = self.host().checkpoint_destroy(&checkpoint)
        {
            if !self.checkpoint_gone(&checkpoint) {
                *pending = Some(change);
                return Err(error.context(
                    "could not keep the network change: NetworkManager still holds its checkpoint",
                ));
            }
            if Instant::now() >= change.rollback_at {
                // too late, NetworkManager already rolled it back.
                // finish that now instead of when the timer fires
                if let Err(undo_error) = self.shared.roll_back(&change) {
                    eprintln!(
                        "network rollback of `{}` on {} failed: {undo_error:#}",
                        change.path.display(),
                        change.interface
                    );
                }
                drop(pending);
                bail!("the network change was already rolled back");
            }
            // gone early means NetworkManager restarted, so nothing rolls the change back anymore
            eprintln!("NetworkManager checkpoint {checkpoint} is gone; keeping the change");
        }
        self.shared.forget();
        prune_certs(&change.path, change.certs.as_deref());
        drop(pending);
        Ok(json!({ "confirmed": true, "path": change.path }))
    }

    fn wait_for_any(&self, interface: &str, before: &Reach) -> Option<Reach> {
        if before.addresses.is_empty() {
            return self.reach(interface).ok();
        }
        let deadline = Instant::now().checked_add(self.settle_timeout)?;
        loop {
            if let Ok(now) = self.reach(interface)
                && before.kept_in(&now)
            {
                return Some(now);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(SETTLE_POLL.min(self.settle_timeout));
        }
    }

    fn timer_delay(&self, change: &Pending) -> Duration {
        let remaining = change.rollback_at.saturating_duration_since(Instant::now());
        if change.checkpoint.is_some() {
            remaining.saturating_add(self.grace)
        } else {
            remaining
        }
    }

    fn arm_rollback(&self, token: String, delay: Duration) {
        let shared = Arc::clone(&self.shared);
        thread::spawn(move || {
            thread::sleep(delay);
            // hold the lock for the whole rollback so a racing
            // `confirm` or `configure` sees consistent state
            let mut guard = lock(&shared.pending);
            if let Some(change) = guard.take_if(|change| change.token == token) {
                eprintln!(
                    "network change to `{}` was not confirmed; rolling back",
                    change.path.display()
                );
                if let Err(error) = shared.roll_back(&change) {
                    eprintln!(
                        "network rollback of `{}` on {} failed: {error:#}",
                        change.path.display(),
                        change.interface
                    );
                }
            }
            drop(guard);
        });
    }
}

fn restore_keyfile(host: &dyn NetworkHost, change: &Pending) -> Result<()> {
    match &change.previous {
        Some(previous) => {
            write_keyfile(&change.path, previous)?;
            host.relabel(&change.path)
        }
        None => remove_keyfile(&change.path),
    }
}

fn roll_back(host: &dyn NetworkHost, change: &Pending) -> Result<()> {
    if let Some(checkpoint) = &change.checkpoint
        && let Err(error) = host.checkpoint_rollback(checkpoint)
    {
        // usually bc NetworkManager already rolled it
        // back at its deadline, or dropped it on restart
        eprintln!(
            "NetworkManager checkpoint {checkpoint} was not rolled back ({error:#}); restoring \
             the previous profile directly"
        );
    }
    finish_rollback(host, change)
}

// a checkpoint restores (on disk too) and reactivates the profile that was active and
// deletes a profile the change added. it doesn't touch a changed profile that wasn't active,
// and does nothing at all if NetworkManager restarted in between or there was no checkpoint
fn finish_rollback(host: &dyn NetworkHost, change: &Pending) -> Result<()> {
    let on_disk = read_keyfile(&change.path)?;
    // NetworkManager rewrites a profile it restores, so the change's
    // own keyfile still being there means it wasn't restored
    let untouched = on_disk
        .as_deref()
        .is_some_and(|keyfile| digest(keyfile) == change.written);
    match &change.previous {
        // byte for byte so the certs it names are kept when pruning
        Some(previous) if on_disk.as_ref() != Some(previous) => {
            restore_keyfile(host, change)?;
            // if another profile was active bring it back even if reloading
            // this one failed. re-upping this one would just reapply the
            // broken in-memory settings, so then the error stands
            if let Err(error) = host.load(&change.path) {
                match &change.previously_active {
                    Some(uuid) if *uuid != change.uuid => {
                        eprintln!("failed to reload `{}`: {error:#}", change.path.display());
                    }
                    _ => return Err(error),
                }
            }
        }
        None if on_disk.is_some() => {
            if let Err(error) = host.delete(&change.uuid) {
                eprintln!("failed to delete profile {}: {error:#}", change.uuid);
            }
            restore_keyfile(host, change)?;
        }
        _ => {}
    }
    let active = host.active_connection(&change.interface);
    match &change.previously_active {
        // reloading a keyfile alone doesn't reapply it to an active device
        Some(uuid) => {
            if active.as_ref() != Some(uuid) || (untouched && *uuid == change.uuid) {
                host.activate(uuid)?;
            }
        }
        // nothing was active, so take the restored profile down
        // unless it's already down (failed to activate, say)
        None => {
            if active.as_deref() == Some(change.uuid.as_str()) {
                host.deactivate(&change.uuid)?;
            }
        }
    }
    Ok(())
}

// when the profile can't be read nothing gets pruned bc it may still name any of them
fn prune_certs(path: &Path, dir: Option<&Path>) {
    let Some(dir) = dir else { return };
    match read_keyfile(path) {
        Ok(keyfile) => certs::prune(dir, keyfile.as_deref()),
        Err(error) => eprintln!(
            "not pruning `{}`: failed to read `{}`: {error:#}",
            dir.display(),
            path.display()
        ),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn random_token() -> String {
    let mut value = [0_u8; 24];
    rand::rng().fill(&mut value[..]);
    URL_SAFE_NO_PAD.encode(value)
}

fn digest(keyfile: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(keyfile))
}

fn after(duration: Duration) -> Instant {
    Instant::now()
        .checked_add(duration)
        .unwrap_or_else(Instant::now)
}

#[cfg(test)]
pub(super) mod fake {
    use std::sync::atomic::AtomicBool;

    use super::*;

    struct Checkpoint {
        path: String,
        active: Option<String>,
        addresses: Vec<IpAddr>,
        gateways: Vec<IpAddr>,
    }

    #[derive(Default)]
    pub(crate) struct FakeHost {
        addresses: Mutex<Vec<IpAddr>>,
        after_activate: Mutex<Option<Vec<IpAddr>>>,
        gateways: Mutex<Vec<IpAddr>>,
        gateways_after_activate: Mutex<Option<Vec<IpAddr>>>,
        active: Mutex<Option<String>>,
        calls: Mutex<Vec<String>>,
        fail_uuid: Mutex<Option<String>>,
        fail_every_activation: AtomicBool,
        fail_relabel: Mutex<Option<PathBuf>>,
        checkpoints: Mutex<Vec<Checkpoint>>,
        created: std::sync::atomic::AtomicUsize,
        checkpoint_calls: Mutex<Vec<String>>,
        no_checkpoints: AtomicBool,
        rollback_writes: Mutex<Vec<(PathBuf, Option<Vec<u8>>)>>,
    }

    impl FakeHost {
        pub(crate) fn with(addresses: &[&str], active: Option<&str>) -> Arc<Self> {
            let host = Self::default();
            *lock(&host.addresses) = addresses.iter().map(|a| a.parse().unwrap()).collect();
            *lock(&host.active) = active.map(str::to_owned);
            Arc::new(host)
        }

        pub(crate) fn after_activate(&self, addresses: &[&str]) {
            *lock(&self.after_activate) =
                Some(addresses.iter().map(|a| a.parse().unwrap()).collect());
        }

        pub(crate) fn gateways(&self, now: &[&str], after_activate: &[&str]) {
            *lock(&self.gateways) = now.iter().map(|a| a.parse().unwrap()).collect();
            *lock(&self.gateways_after_activate) =
                Some(after_activate.iter().map(|a| a.parse().unwrap()).collect());
        }

        pub(crate) fn fail_activation_of(&self, uuid: &str) {
            *lock(&self.fail_uuid) = Some(uuid.to_owned());
        }

        pub(crate) fn fail_relabel_of(&self, path: &Path) {
            *lock(&self.fail_relabel) = Some(path.to_path_buf());
        }

        pub(crate) fn fail_every_activation(&self) {
            self.fail_every_activation.store(true, Ordering::Relaxed);
        }

        pub(crate) fn without_checkpoints(&self) {
            self.no_checkpoints.store(true, Ordering::Relaxed);
        }

        pub(crate) fn rollback_writes(&self, path: &Path, contents: Option<&[u8]>) {
            lock(&self.rollback_writes).push((path.to_path_buf(), contents.map(<[u8]>::to_vec)));
        }

        pub(crate) fn expire_checkpoints(&self) {
            let paths: Vec<_> = lock(&self.checkpoints)
                .iter()
                .map(|cp| cp.path.clone())
                .collect();
            for path in paths {
                // Tetra's timer may have rolled it back meanwhile
                self.restore(&path).ok();
            }
        }

        pub(crate) fn restart(&self) {
            lock(&self.checkpoints).clear();
        }

        pub(crate) fn calls(&self) -> Vec<String> {
            lock(&self.calls).clone()
        }

        pub(crate) fn checkpoint_calls(&self) -> Vec<String> {
            lock(&self.checkpoint_calls).clone()
        }

        pub(crate) fn held_checkpoints(&self) -> usize {
            lock(&self.checkpoints).len()
        }

        fn take(&self, checkpoint: &str) -> Result<Checkpoint> {
            let mut checkpoints = lock(&self.checkpoints);
            let index = checkpoints
                .iter()
                .position(|cp| cp.path == checkpoint)
                .with_context(|| format!("checkpoint {checkpoint} does not exist"))?;
            Ok(checkpoints.remove(index))
        }

        fn restore(&self, checkpoint: &str) -> Result<()> {
            let checkpoint = self.take(checkpoint)?;
            *lock(&self.active) = checkpoint.active;
            *lock(&self.addresses) = checkpoint.addresses;
            *lock(&self.gateways) = checkpoint.gateways;
            let writes = std::mem::take(&mut *lock(&self.rollback_writes));
            for (path, contents) in writes {
                match contents {
                    Some(contents) => fs::write(&path, contents)?,
                    None => fs::remove_file(&path)?,
                }
            }
            Ok(())
        }
    }

    impl NetworkHost for FakeHost {
        fn routable_addresses(&self, _interface: &str) -> Result<Vec<IpAddr>> {
            Ok(lock(&self.addresses).clone())
        }

        fn default_gateways(&self, _interface: &str) -> Result<Vec<IpAddr>> {
            Ok(lock(&self.gateways).clone())
        }

        fn active_connection(&self, _interface: &str) -> Option<String> {
            lock(&self.active).clone()
        }

        fn relabel(&self, path: &Path) -> Result<()> {
            ensure!(
                lock(&self.fail_relabel).as_deref() != Some(path),
                "restorecon: could not set the context of `{}`",
                path.display()
            );
            Ok(())
        }

        fn load(&self, _path: &Path) -> Result<()> {
            lock(&self.calls).push("load".to_owned());
            Ok(())
        }

        fn activate(&self, uuid: &str) -> Result<()> {
            lock(&self.calls).push(format!("up {uuid}"));
            // like NetworkManager, activating a profile takes
            // down the active one even if the new one then fails
            *lock(&self.active) = None;
            // scripted addresses change either way bc the old profile went down
            let after = lock(&self.after_activate).take();
            if let Some(after) = after {
                *lock(&self.addresses) = after;
            }
            let gateways = lock(&self.gateways_after_activate).take();
            if let Some(gateways) = gateways {
                *lock(&self.gateways) = gateways;
            }
            if self.fail_every_activation.load(Ordering::Relaxed)
                || lock(&self.fail_uuid).as_deref() == Some(uuid)
            {
                bail!(
                    "Error: Connection activation failed: Secrets were required, but not provided"
                );
            }
            *lock(&self.active) = Some(uuid.to_owned());
            Ok(())
        }

        fn deactivate(&self, uuid: &str) -> Result<()> {
            lock(&self.calls).push(format!("down {uuid}"));
            ensure!(
                lock(&self.active)
                    .take_if(|active| active == uuid)
                    .is_some(),
                "Error: '{uuid}' is not an active connection"
            );
            Ok(())
        }

        fn delete(&self, uuid: &str) -> Result<()> {
            lock(&self.calls).push(format!("delete {uuid}"));
            lock(&self.active).take_if(|active| active == uuid);
            Ok(())
        }

        fn checkpoint_create(&self, _interface: &str, _timeout: Duration) -> Result<String> {
            ensure!(
                !self.no_checkpoints.load(Ordering::Relaxed),
                "`busctl` failed: Unknown method CheckpointCreate"
            );
            lock(&self.checkpoint_calls).push("create".to_owned());
            let id = self.created.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let path = format!("/org/freedesktop/NetworkManager/Checkpoint/{id}");
            lock(&self.checkpoints).push(Checkpoint {
                path: path.clone(),
                active: lock(&self.active).clone(),
                addresses: lock(&self.addresses).clone(),
                gateways: lock(&self.gateways).clone(),
            });
            Ok(path)
        }

        fn checkpoint_adjust(&self, checkpoint: &str, _timeout: Duration) -> Result<()> {
            lock(&self.checkpoint_calls).push("adjust".to_owned());
            ensure!(
                lock(&self.checkpoints)
                    .iter()
                    .any(|cp| cp.path == checkpoint),
                "checkpoint {checkpoint} does not exist"
            );
            Ok(())
        }

        fn checkpoint_destroy(&self, checkpoint: &str) -> Result<()> {
            lock(&self.checkpoint_calls).push("destroy".to_owned());
            self.take(checkpoint).map(drop)
        }

        fn checkpoint_rollback(&self, checkpoint: &str) -> Result<()> {
            lock(&self.checkpoint_calls).push("rollback".to_owned());
            self.restore(checkpoint)
        }

        fn checkpoints(&self) -> Result<Vec<String>> {
            Ok(lock(&self.checkpoints)
                .iter()
                .map(|cp| cp.path.clone())
                .collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeHost;
    use super::*;
    use itertools::Itertools;

    fn state(dir: &Path) -> PathBuf {
        dir.join("state/pending.json")
    }

    fn safe_apply(host: &Arc<FakeHost>, rollback_after: Duration, dir: &Path) -> SafeApply {
        SafeApply::with_timing(
            Arc::clone(host) as Arc<dyn NetworkHost>,
            state(dir),
            rollback_after,
            Duration::from_millis(50),
            Duration::ZERO,
        )
    }

    fn change<'a>(
        interface: &'a str,
        path: &'a Path,
        uuid: &'a str,
        contents: &'a [u8],
    ) -> Change<'a> {
        Change {
            interface,
            path,
            uuid,
            contents,
            certs: None,
            pem_files: &[],
        }
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now().checked_add(Duration::from_secs(5)).unwrap();
        while !condition() {
            assert!(Instant::now() < deadline, "timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn keeping_an_address_needs_no_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let host = FakeHost::with(&["2001:db8::2"], None);
        host.after_activate(&["2001:db8::2", "192.0.2.10"]);

        let response = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&change("eth0", &path, "new", b"new"))
            .unwrap();

        assert_eq!(response["confirmation_required"], false);
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(host.checkpoint_calls(), ["create", "destroy"]);
        assert_eq!(host.held_checkpoints(), 0);
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn host_without_routable_addresses_needs_no_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let host = FakeHost::with(&[], None);

        let response = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&change("eth0", &path, "new", b"new"))
            .unwrap();

        assert_eq!(response["confirmation_required"], false);
    }

    #[test]
    fn losing_every_address_rolls_back_to_the_previous_keyfile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10", "2001:db8::2"], Some("same"));
        host.without_checkpoints();
        host.after_activate(&["198.51.100.4"]);
        let apply = safe_apply(&host, Duration::from_millis(100), dir.path());

        let response = apply.apply(&change("eth0", &path, "same", b"new")).unwrap();
        assert_eq!(response["confirmation_required"], true);
        assert!(response["confirmation_token"].as_str().is_some());
        assert_eq!(fs::read(&path).unwrap(), b"new");

        apply
            .apply(&change("eth0", &path, "same", b"x"))
            .unwrap_err();

        wait_until(|| fs::read(&path).unwrap() == b"old");
        wait_until(|| lock(&apply.shared.pending).is_none());
        assert_eq!(host.calls(), ["load", "up same", "load", "up same"]);
    }

    #[test]
    fn rolling_back_a_new_profile_deletes_it_and_reactivates_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let host = FakeHost::with(&["192.0.2.10"], Some("cloud-init"));
        host.without_checkpoints();
        host.after_activate(&[]);
        let apply = safe_apply(&host, Duration::from_millis(50), dir.path());

        let response = apply.apply(&change("eth0", &path, "new", b"new")).unwrap();
        assert_eq!(response["confirmation_required"], true);

        wait_until(|| !path.exists());
        wait_until(|| host.calls().len() == 4);
        assert_eq!(
            host.calls(),
            ["load", "up new", "delete new", "up cloud-init"]
        );
    }

    #[test]
    fn rolling_back_with_nothing_previously_active_deactivates_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10"], None);
        host.without_checkpoints();
        host.after_activate(&[]);
        let apply = safe_apply(&host, Duration::from_millis(20), dir.path());

        apply.apply(&change("eth0", &path, "u", b"new")).unwrap();

        wait_until(|| host.calls().len() == 4);
        assert_eq!(host.calls(), ["load", "up u", "load", "down u"]);
        assert_eq!(fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn confirming_keeps_the_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10"], None);
        host.after_activate(&["192.0.2.99"]);
        let apply = safe_apply(&host, Duration::from_millis(200), dir.path());

        let response = apply.apply(&change("eth0", &path, "u", b"new")).unwrap();
        let token = response["confirmation_token"].as_str().unwrap();

        apply.confirm("wrong").unwrap_err();
        assert_eq!(apply.confirm(token).unwrap()["confirmed"], true);
        apply.confirm(token).unwrap_err();

        thread::sleep(Duration::from_millis(400));
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(host.calls(), ["load", "up u"]);
    }

    #[test]
    fn confirming_after_rollback_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10"], None);
        host.after_activate(&[]);
        let apply = safe_apply(&host, Duration::from_millis(20), dir.path());

        let response = apply.apply(&change("eth0", &path, "u", b"new")).unwrap();
        let token = response["confirmation_token"].as_str().unwrap().to_owned();

        wait_until(|| lock(&apply.shared.pending).is_none());
        apply.confirm(&token).unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn a_failed_activation_is_undone_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wifi-wlan0.nmconnection");
        let host = FakeHost::with(&[], Some("ethernet"));
        host.without_checkpoints();
        host.fail_activation_of("new");
        let apply = safe_apply(&host, Duration::from_secs(60), dir.path());

        let error = apply
            .apply_or_revert(&change("wlan0", &path, "new", b"new"))
            .unwrap_err();

        assert!(
            format!("{error:#}").contains("Secrets were required"),
            "{error:#}"
        );
        assert!(!path.exists());
        assert_eq!(
            host.calls(),
            ["load", "up new", "delete new", "up ethernet"]
        );
        assert!(lock(&apply.shared.pending).is_none());
    }

    #[test]
    fn a_failed_activation_restores_the_previous_keyfile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wifi-wlan0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10"], Some("same"));
        host.fail_activation_of("same");

        let error = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply_or_revert(&change("wlan0", &path, "same", b"new"))
            .unwrap_err();

        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(host.calls(), ["load", "up same", "load", "up same"]);
        let message = format!("{error:#}");
        assert!(
            message.contains("undoing the change failed too"),
            "{message}"
        );
        assert!(message.contains("Secrets were required"), "{message}");
    }

    #[test]
    fn losing_the_default_gateway_needs_confirmation() {
        // same static address, but the gateway is gone (or typo'd)
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let host = FakeHost::with(&["192.0.2.10"], None);
        host.gateways(&["192.0.2.1"], &[]);
        host.after_activate(&["192.0.2.10"]);
        let apply = safe_apply(&host, Duration::from_secs(60), dir.path());

        let response = apply.apply(&change("eth0", &path, "u", b"new")).unwrap();

        assert_eq!(response["confirmation_required"], true);
        let token = response["confirmation_token"].as_str().unwrap();
        // the token can be recovered when the response gets lost
        let pending = apply.pending();
        assert_eq!(pending["pending"]["confirmation_token"], token);
        assert!(pending["pending"]["rollback_in_seconds"].as_u64().unwrap() <= 60);
        apply.confirm(token).unwrap();
        assert!(apply.pending()["pending"].is_null());
    }

    #[test]
    fn keeping_an_address_and_a_gateway_needs_no_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let host = FakeHost::with(&["192.0.2.10"], None);
        host.gateways(&["192.0.2.1", "fe80::1"], &["fe80::1"]);
        host.after_activate(&["192.0.2.10"]);

        let response = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&change("eth0", &path, "u", b"new"))
            .unwrap();

        assert_eq!(response["confirmation_required"], false);
        assert_eq!(response["gateways_after"], json!(["fe80::1"]));
    }

    #[test]
    fn a_failed_activation_that_cuts_the_host_off_is_undone_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10"], Some("u"));
        host.fail_activation_of("u");
        host.after_activate(&[]);
        let apply = safe_apply(&host, Duration::from_secs(60), dir.path());

        let error = apply
            .apply(&change("eth0", &path, "u", b"new"))
            .unwrap_err();

        assert!(
            format!("{error:#}").contains("Secrets were required"),
            "{error:#}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(lock(&apply.shared.pending).is_none());
    }

    fn pem_files(dir: &Path) -> Vec<certs::PemFile> {
        let mut settings: crate::types::Wired8021x = serde_json::from_value(json!({
            "eap": "tls",
            "identity": "host",
            "client_cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            "private_key": "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n",
        }))
        .unwrap();
        certs::externalize(&mut settings, dir)
    }

    #[test]
    fn a_failed_activation_of_an_inactive_profile_is_undone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wifi-wlan0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let certs = dir.path().join("certs");
        let pem_files = pem_files(&certs);
        let host = FakeHost::with(&[], None);
        host.fail_activation_of("u");

        let error = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply_or_revert(&Change {
                certs: Some(&certs),
                pem_files: &pem_files,
                ..change("wlan0", &path, "u", b"new")
            })
            .unwrap_err();

        let message = format!("{error:#}");
        assert!(message.contains("the change was undone"), "{message}");
        assert!(message.contains("Secrets were required"), "{message}");
        assert_eq!(host.calls(), ["load", "up u", "load"]);
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(!certs.exists());
    }

    #[test]
    fn a_refused_change_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let certs = dir.path().join("certs");
        let pem_files = pem_files(&certs);
        let host = FakeHost::with(&["192.0.2.10"], None);
        host.after_activate(&[]);
        let apply = safe_apply(&host, Duration::from_secs(60), dir.path());
        let response = apply.apply(&change("eth0", &path, "u", b"first")).unwrap();
        assert_eq!(response["confirmation_required"], true);

        apply
            .apply(&Change {
                certs: Some(&certs),
                pem_files: &pem_files,
                ..change("eth0", &path, "u", b"second")
            })
            .unwrap_err();

        assert!(!certs.exists());
        assert_eq!(fs::read(&path).unwrap(), b"first");
    }

    #[test]
    fn a_failed_write_keeps_the_previous_keyfile_and_its_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eth0.nmconnection");
        let certs = dir.path().join("certs");
        let old_certs = certs::write(&pem_files(&certs)).unwrap();
        let old = old_certs
            .iter()
            .map(|cert| cert.display().to_string())
            .join("\n");
        fs::write(&path, &old).unwrap();
        let host = FakeHost::with(&["192.0.2.10"], Some("u"));
        host.fail_relabel_of(&path);

        let error = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&Change {
                certs: Some(&certs),
                ..change("eth0", &path, "u", b"new")
            })
            .unwrap_err();

        assert!(format!("{error:#}").contains("restorecon"), "{error:#}");
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        assert!(old_certs.iter().all(|cert| cert.exists()));
        assert_eq!(host.calls(), [] as [std::string::String; 0]);
        assert_eq!(host.checkpoint_calls(), ["create", "destroy"]);
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn certificates_are_kept_when_the_profile_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let certs = dir.path().join("certs");
        certs::write(&pem_files(&certs)).unwrap();
        // a keyfile that's a symlink is refused, not treated as missing
        let path = dir.path().join("eth0.nmconnection");
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &path).unwrap();

        prune_certs(&path, Some(&certs));
        assert_eq!(fs::read_dir(&certs).unwrap().count(), 2);

        fs::remove_file(&path).unwrap();
        prune_certs(&path, Some(&certs));
        assert!(!certs.exists());
    }

    fn cut_off(dir: &Path) -> (PathBuf, Arc<FakeHost>) {
        let path = dir.join("eth0.nmconnection");
        fs::write(&path, b"old").unwrap();
        let host = FakeHost::with(&["192.0.2.10"], Some("same"));
        host.after_activate(&["198.51.100.4"]);
        (path, host)
    }

    #[test]
    fn a_lost_change_keeps_its_checkpoint_until_confirmed() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        let apply = safe_apply(&host, Duration::from_secs(60), dir.path());

        let response = apply.apply(&change("eth0", &path, "same", b"new")).unwrap();

        assert_eq!(response["confirmation_required"], true);
        assert_eq!(response["rollback_by"], "networkmanager");
        assert_eq!(
            response["checkpoint"],
            "/org/freedesktop/NetworkManager/Checkpoint/1"
        );
        assert_eq!(host.checkpoint_calls(), ["create", "adjust"]);
        assert_eq!(host.held_checkpoints(), 1);
        let state = state(dir.path());
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let saved: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        assert_eq!(saved["token"], response["confirmation_token"]);
        assert_eq!(saved["checkpoint"], response["checkpoint"]);

        apply
            .confirm(response["confirmation_token"].as_str().unwrap())
            .unwrap();

        assert_eq!(host.checkpoint_calls(), ["create", "adjust", "destroy"]);
        assert_eq!(host.held_checkpoints(), 0);
        assert!(!state.exists());
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(host.calls(), ["load", "up same"]);
    }

    #[test]
    fn tetra_finishes_networkmanagers_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        // NetworkManager writes the restored profile in its own format
        host.rollback_writes(&path, Some(b"old, as NetworkManager writes it"));
        let apply = safe_apply(&host, Duration::from_millis(100), dir.path());

        let response = apply.apply(&change("eth0", &path, "same", b"new")).unwrap();
        assert_eq!(response["confirmation_required"], true);
        // NetworkManager's timeout fires, then Tetra's
        host.expire_checkpoints();
        assert_eq!(host.active_connection("eth0").as_deref(), Some("same"));
        wait_until(|| lock(&apply.shared.pending).is_none());

        // back byte for byte. NetworkManager already
        // reactivated the profile so Tetra only reloads it
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(host.calls(), ["load", "up same", "load"]);
        assert_eq!(host.checkpoint_calls(), ["create", "adjust", "rollback"]);
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn a_failed_new_profile_is_rolled_back_through_its_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wifi-wlan0.nmconnection");
        let host = FakeHost::with(&[], Some("ethernet"));
        host.fail_activation_of("new");
        // DELETE_NEW_CONNECTIONS: NetworkManager deletes the new profile
        host.rollback_writes(&path, None);

        let error = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply_or_revert(&change("wlan0", &path, "new", b"new"))
            .unwrap_err();

        assert!(
            format!("{error:#}").contains("the change was undone"),
            "{error:#}"
        );
        assert!(!path.exists());
        assert_eq!(host.checkpoint_calls(), ["create", "rollback"]);
        assert_eq!(host.calls(), ["load", "up new"]);
        assert_eq!(host.active_connection("wlan0").as_deref(), Some("ethernet"));
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn a_restarted_tetra_recovers_the_pending_change() {
        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        let response = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&change("eth0", &path, "same", b"new"))
            .unwrap();
        let token = response["confirmation_token"].as_str().unwrap();

        let restarted = safe_apply(&host, Duration::from_secs(60), dir.path());

        let pending = restarted.pending();
        assert_eq!(pending["pending"]["confirmation_token"], token);
        assert_eq!(pending["pending"]["checkpoint"], response["checkpoint"]);
        assert_eq!(pending["pending"]["path"], path.to_str().unwrap());
        let remaining = pending["pending"]["rollback_in_seconds"].as_u64().unwrap();
        assert!((58..=60).contains(&remaining), "{remaining}");
        restarted.ensure_settled(&path).unwrap_err();
        restarted.confirm(token).unwrap();
        assert_eq!(host.held_checkpoints(), 0);
        assert!(!state(dir.path()).exists());
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn a_change_tetra_rolls_back_survives_a_restart_too() {
        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        host.without_checkpoints();
        let response = safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&change("eth0", &path, "same", b"new"))
            .unwrap();
        assert_eq!(response["rollback_by"], "tetra");
        assert!(response["checkpoint"].is_null());

        let restarted = safe_apply(&host, Duration::from_secs(60), dir.path());

        assert_eq!(
            restarted.pending()["pending"]["confirmation_token"],
            response["confirmation_token"]
        );
    }

    fn make_overdue(dir: &Path) {
        let mut saved: Value = serde_json::from_slice(&fs::read(state(dir)).unwrap()).unwrap();
        saved["rollback_at"] = 0.into();
        fs::write(state(dir), serde_json::to_vec(&saved).unwrap()).unwrap();
    }

    #[test]
    fn an_overdue_change_whose_checkpoint_is_gone_is_rolled_back_on_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        safe_apply(&host, Duration::from_secs(60), dir.path())
            .apply(&change("eth0", &path, "same", b"new"))
            .unwrap();
        // NetworkManager restarted (with the host, say)
        // and dropped the checkpoint without rolling back
        host.restart();
        make_overdue(dir.path());

        let restarted = safe_apply(&host, Duration::from_secs(60), dir.path());
        restarted.recover();

        wait_until(|| lock(&restarted.shared.pending).is_none());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        // nothing restored the profile, so Tetra reactivates it too
        assert_eq!(host.calls(), ["load", "up same", "load", "up same"]);
        assert_eq!(host.checkpoint_calls(), ["create", "adjust", "rollback"]);
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn a_change_whose_checkpoint_vanished_early_can_still_be_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        let apply = safe_apply(&host, Duration::from_secs(60), dir.path());
        let response = apply.apply(&change("eth0", &path, "same", b"new")).unwrap();
        host.restart();

        assert_eq!(
            apply.pending()["pending"]["confirmation_token"],
            response["confirmation_token"]
        );
        apply
            .confirm(response["confirmation_token"].as_str().unwrap())
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(host.calls(), ["load", "up same"]);
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn confirming_after_networkmanager_rolled_back_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (path, host) = cut_off(dir.path());
        host.rollback_writes(&path, Some(b"old, as NetworkManager writes it"));
        // Tetra's own timer would only fire long after NetworkManager's
        let apply = SafeApply::with_timing(
            Arc::clone(&host) as Arc<dyn NetworkHost>,
            state(dir.path()),
            Duration::from_millis(20),
            Duration::from_millis(50),
            Duration::from_secs(60),
        );
        let response = apply.apply(&change("eth0", &path, "same", b"new")).unwrap();
        host.expire_checkpoints();
        thread::sleep(Duration::from_millis(40));

        let error = apply
            .confirm(response["confirmation_token"].as_str().unwrap())
            .unwrap_err();

        assert!(error.to_string().contains("already rolled back"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(apply.pending()["pending"].is_null());
        assert!(!state(dir.path()).exists());
    }

    #[test]
    fn an_unreadable_state_file_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(state(dir.path()).parent().unwrap()).unwrap();
        fs::write(state(dir.path()), "{not json").unwrap();
        let host = FakeHost::with(&[], None);

        assert!(
            safe_apply(&host, Duration::from_secs(60), dir.path()).pending()["pending"].is_null()
        );
        assert!(!state(dir.path()).exists());
    }
}
