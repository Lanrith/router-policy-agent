use crate::{
    compile::{Directory, Report, recompute},
    config::{Config, Installation, Mode},
    state::{History, OwnershipFloor, Store},
};
use evidence::{binding::Binding, digest, directory::Snapshot, identifier, radius::Checkpoint};
use policy::{
    decision::{Contribution, Location},
    timing::{Clock, Deadline, Profile},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    pub schema: u8,
    pub topology_generation: u64,
    pub facts_sequence: u64,
    pub anchor: Clock,
    pub checkpoint: Checkpoint,
    pub bindings: Vec<Binding>,
    pub issues: BTreeMap<String, usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("config_invalid")]
    Configuration,
    #[error("clock_untrusted")]
    Clock,
    #[error("directory_unverified")]
    Directory,
    #[error("collection_unverified")]
    Collection,
    #[error("history_unverified")]
    History,
    #[error("superseded")]
    Superseded,
    #[error("expired")]
    Expired,
    #[error("waiting")]
    Waiting,
    #[error("installation_unverified")]
    Verification,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub writer_epoch: u64,
    pub generation: u64,
    pub topology_generation: u64,
}

#[derive(Clone, Debug)]
pub struct Proposal {
    fence: u64,
    pub revision: Revision,
    pub directory_receipt: String,
    pub guard: Deadline,
    pub desired: Vec<Contribution>,
    pub report: Report,
    /// Moving an address into a new episode requires first withdrawing
    /// the superseded episode, even if exactly the same rule applies.
    pub replacements: BTreeSet<String>,
}

impl Proposal {
    /// True only when the installed, earlier deadlines are conservative
    /// for the exact same set of contributions. No authorization changes
    /// until a subsequent publication succeeds.
    pub fn can_defer_extension(&self, previous: &[Contribution]) -> bool {
        self.replacements.is_empty()
            && self.desired.len() == previous.len()
            && self.desired.iter().zip(previous).all(|(next, prior)| {
                next.device == prior.device
                    && next.provenance == prior.provenance
                    && next.rule == prior.rule
                    && next.deadline.earlier(prior.deadline) == prior.deadline
            })
    }

    pub fn surviving(&self) -> impl Iterator<Item = &Contribution> {
        self.desired.iter().filter(|grant| {
            if self.replacements.is_empty() {
                return true;
            }
            let Location::Network { link, .. } = &grant.device.location else {
                return false;
            };
            !self
                .replacements
                .contains(&format!("{}/{}", link.routing_domain, grant.device.address))
        })
    }
}

fn update_ownership(
    history: &mut History,
    bindings: &mut Vec<Binding>,
) -> Result<BTreeSet<String>, Error> {
    let mut replacements = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut accepted = Vec::new();
    for binding in bindings.drain(..) {
        let Location::Network { link, .. } = &binding.endpoint.location else {
            return Err(Error::Collection);
        };
        let key = format!("{}/{}", link.routing_domain, binding.endpoint.address);
        if !seen.insert(key.clone()) {
            return Err(Error::Collection);
        }
        let identity = (
            &binding.device_key,
            binding.mac,
            &binding.admission_id,
            &binding.nas,
            &binding.nas_epoch,
            &binding.session,
            &binding.attachment,
            link,
        );
        let holder = digest(&serde_json::to_vec(&identity).map_err(|_| Error::Collection)?);
        if let Some(floor) = history.ownership.get_mut(&key) {
            if binding.generation < floor.generation
                || (binding.generation == floor.generation
                    && floor.continuous.as_ref() != Some(&holder))
            {
                floor.continuous = None;
                continue;
            }
            if binding.generation > floor.generation && floor.continuous.is_some() {
                replacements.insert(key.clone());
            }
        }
        history.ownership.insert(
            key,
            OwnershipFloor {
                generation: binding.generation,
                continuous: Some(holder),
            },
        );
        accepted.push(binding);
    }
    for (key, floor) in &mut history.ownership {
        if !seen.contains(key) {
            floor.continuous = None;
        }
    }
    if history.ownership.len() > 65_536 {
        return Err(Error::History);
    }
    *bindings = accepted;
    Ok(replacements)
}

fn validate_binding(site: &Installation, binding: &Binding, checkpoint: &Checkpoint) -> bool {
    let Location::Network { link, prefix, mac } = &binding.endpoint.location else {
        return false;
    };
    binding.endpoint.valid()
        && *mac == binding.mac.to_string()
        && site
            .topology
            .networks
            .iter()
            .any(|n| n.link == *link && n.admits(prefix))
        && site.topology.ports.iter().any(|p| {
            p.nas_id == binding.nas
                && p.attachment == binding.attachment
                && p.networks.contains(&link.network)
        })
        && checkpoint
            .retired
            .permits(&binding.admission_id, checkpoint.cursor)
        && binding.generation > 0
        && (4..=5).contains(&binding.observations.len())
        && [
            &binding.device_key,
            &binding.admission_id,
            &binding.session,
            &binding.nas_epoch,
        ]
        .iter()
        .all(|v| identifier(v))
}

pub struct Engine {
    site: Installation,
    profile: Profile,
    store: Option<Store>,
    history: History,
    reserved_until: u64,
    fence: u64,
    fresh_after: Clock,
    clock: Clock,
    directory: Option<Directory>,
    collection: Option<Collection>,
    replacements: BTreeSet<String>,
    previous: Vec<Contribution>,
    failed: bool,
}

impl Engine {
    pub fn start(
        config: Config,
        now: Clock,
        durable: Option<(Store, History)>,
    ) -> Result<Self, Error> {
        let profile = config
            .validate()
            .ok()
            .flatten()
            .ok_or(Error::Configuration)?;
        let site = config.installation.ok_or(Error::Configuration)?;
        let (store, history) = match (config.mode, durable) {
            (Mode::Shadow, None) => (None, History::empty(1)),
            (Mode::Enforce, Some((store, history))) => (Some(store), history),
            _ => return Err(Error::Configuration),
        };
        if history.topology_generation > site.topology.generation {
            return Err(Error::History);
        }
        Ok(Self {
            site,
            profile,
            store,
            reserved_until: history.generation,
            history,
            fence: 0,
            fresh_after: now,
            clock: now,
            directory: None,
            collection: None,
            replacements: BTreeSet::new(),
            previous: Vec::new(),
            failed: false,
        })
    }

    pub fn history(&self) -> &History {
        &self.history
    }
    pub fn current(&self) -> &[Contribution] {
        &self.previous
    }
    pub fn snapshot(&self) -> Option<&Snapshot> {
        self.directory.as_ref().map(|d| &d.snapshot)
    }
    pub fn batch(&self) -> Option<&Collection> {
        self.collection.as_ref()
    }

    fn advance(&mut self) -> Result<(), Error> {
        self.fence = self.fence.checked_add(1).ok_or(Error::History)?;
        if self.failed {
            return Err(Error::History);
        }
        Ok(())
    }

    // Reserve a generation interval together with any changed negative
    // evidence. A crash consumes the unused tail. A guard refresh with
    // identical inputs incurs no synchronous writes.
    fn persist(&mut self) -> Result<(), Error> {
        let Some(store) = &mut self.store else {
            return Ok(());
        };
        self.failed = true;
        let mut state = self.history.clone();
        state.generation = self
            .reserved_until
            .max(state.generation)
            .checked_add(1024)
            .ok_or(Error::History)?;
        store.persist(&state).map_err(|_| Error::History)?;
        self.reserved_until = state.generation;
        self.failed = false;
        Ok(())
    }

    pub fn invalidate_clock(&mut self, now: Clock) {
        self.fresh_after = now;
        self.clock = now;
        self.directory = None;
        self.collection = None;
        self.previous.clear();
        self.fence = self.fence.saturating_add(1);
    }

    pub fn observe_clock(&mut self, now: Clock) -> Result<(), Error> {
        if now.check(self.clock, self.profile).is_err() {
            self.invalidate_clock(now);
            return Err(Error::Clock);
        }
        self.clock = now;
        Ok(())
    }

    /// An incomplete read never calls this method. Keep the last complete
    /// read under its original lease on failure.
    pub fn directory(&mut self, snapshot: Snapshot, now: Clock) -> Result<(), Error> {
        self.observe_clock(now)?;
        let snapshot = snapshot
            .validate(&self.site.issuer, self.history.directory.as_ref())
            .map_err(|_| Error::Directory)?;
        if snapshot.watermark().authority != self.site.directory_authority
            // The adapter already deducted the maximum replica lag. A
            // pre-barrier snapshot cannot be used on a fresh arm.
            || snapshot.started_ms() < self.fresh_after.utc_ms
            || snapshot.started_ms() > now.utc_ms
            || self
                .directory
                .as_ref()
                .is_some_and(|last| snapshot.started_ms() <= last.snapshot.started_ms())
        {
            return Err(Error::Directory);
        }
        self.advance()?;
        if self.history.directory.as_ref() != Some(snapshot.watermark()) {
            self.history.directory = Some(snapshot.watermark().clone());
            self.persist()?;
        }
        self.directory = Some(Directory::new(snapshot));
        Ok(())
    }

    /// Never present the last successful prediction as current after a
    /// failed publication or withdrawal. This does not move a watermark.
    pub fn clear_predictions(&mut self) -> bool {
        let had_grants = !self.previous.is_empty();
        self.previous.clear();
        self.fence = self.fence.saturating_add(1);
        had_grants
    }

    pub fn disconnect(&mut self) -> Result<(), Error> {
        self.advance()?;
        self.collection = None;
        self.previous.clear();
        Ok(())
    }

    pub fn collect(&mut self, mut batch: Collection, now: Clock) -> Result<(), Error> {
        self.observe_clock(now)?;
        self.advance()?;
        let last = self.collection.take();
        let checkpoint = &batch.checkpoint;
        if batch.schema != 1
            || batch.topology_generation != self.site.topology.generation
            || batch.facts_sequence == 0
            || batch.facts_sequence < self.history.facts_sequence
            || batch.bindings.len() > 32768
            || batch.anchor.boot_ms < self.fresh_after.boot_ms
            || now.check(batch.anchor, self.profile).is_err()
            || self.profile.guard(batch.anchor).remaining(now) == 0
            || last.is_some_and(|last| {
                last.anchor.boot_ms > batch.anchor.boot_ms
                    || (last.anchor.boot_ms == batch.anchor.boot_ms
                        && last.checkpoint.epoch == checkpoint.epoch
                        && last.checkpoint.cursor >= checkpoint.cursor)
            })
            || !identifier(&checkpoint.epoch)
            || !crate::config::is_digest(&checkpoint.chain)
            || self.history.retired_journals.contains(&checkpoint.epoch)
            || !checkpoint.retired.valid(checkpoint.cursor)
            || self.history.journal.as_ref().is_some_and(|last| {
                checkpoint.epoch == last.epoch
                    && (checkpoint.cursor < last.cursor
                        || (checkpoint.cursor == last.cursor && checkpoint != last)
                        || !last.retired.is_subset(&checkpoint.retired))
            })
            || !batch
                .bindings
                .iter()
                .all(|b| validate_binding(&self.site, b, checkpoint))
        {
            return Err(Error::Collection);
        }
        let mut history = self.history.clone();
        if let Some(previous) = &history.journal
            && previous.epoch != checkpoint.epoch
        {
            // The collector authenticated a new FreeRADIUS origin. Consume
            // its first snapshot only as a withdrawal. Even an old origin
            // with a higher cursor cannot become current again.
            if history.retired_journals.len() >= 4096 {
                return Err(Error::History);
            }
            history.retired_journals.insert(previous.epoch.clone());
            batch.bindings.clear();
            self.fresh_after = now;
        }
        // The collector also requires a current confirmation. This independent
        // barrier covers a restarted reconciler with a still-running collector.
        batch.bindings.retain(|binding| {
            binding
                .observations
                .iter()
                .all(|observation| observation.observed_ms >= self.fresh_after.utc_ms)
        });
        self.replacements
            .extend(update_ownership(&mut history, &mut batch.bindings)?);
        history.topology_generation = batch.topology_generation;
        history.facts_sequence = batch.facts_sequence;
        history.journal = Some(batch.checkpoint.clone());
        let changed = self.history.topology_generation != history.topology_generation
            || self.history.ownership != history.ownership
            || self.history.journal != history.journal;
        self.history = history;
        if changed {
            self.persist()?;
        }
        self.collection = Some(batch);
        Ok(())
    }

    pub fn prepare(&mut self, now: Clock) -> Result<Proposal, Error> {
        self.observe_clock(now)?;
        self.advance()?;
        let collection = self.collection.as_ref().ok_or(Error::Waiting)?;
        let guard = self.profile.guard(collection.anchor);
        if guard.remaining(now) == 0 {
            return Err(Error::Expired);
        }
        let directory = self.directory.as_ref().ok_or(Error::Waiting)?;
        let (desired, report) = recompute(
            &self.site,
            self.profile,
            directory,
            &collection.bindings,
            &self.previous,
            now,
        )
        .map_err(|_| Error::Configuration)?;
        self.history.generation = self
            .history
            .generation
            .checked_add(1)
            .ok_or(Error::History)?;
        if self.history.generation > self.reserved_until {
            self.persist()?;
        }
        let directory_receipt = self.snapshot().ok_or(Error::Waiting)?.receipt();
        Ok(Proposal {
            directory_receipt,
            fence: self.fence,
            revision: Revision {
                writer_epoch: self.history.writer_epoch,
                generation: self.history.generation,
                topology_generation: self.history.topology_generation,
            },
            desired,
            report,
            guard,
            replacements: self.replacements.clone(),
        })
    }

    pub fn check(&self, proposal: &Proposal, now: Clock) -> Result<(), Error> {
        if self.failed
            || proposal.fence != self.fence
            || proposal.revision.generation != self.history.generation
        {
            return Err(Error::Superseded);
        }
        now.check(self.clock, self.profile)
            .map_err(|_| Error::Clock)?;
        if proposal.guard.remaining(now) == 0
            || proposal
                .desired
                .iter()
                .any(|entry| entry.deadline.remaining(now) == 0)
        {
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// In enforce mode this consumes an independent writer readback. A
    /// successful submission or transport acknowledgement is insufficient.
    pub fn finish(
        &mut self,
        proposal: Proposal,
        now: Clock,
        verified: Option<Revision>,
    ) -> Result<(), Error> {
        self.check(&proposal, now)?;
        self.advance()?;
        if self.store.is_some() && verified != Some(proposal.revision) {
            self.previous.clear();
            return Err(Error::Verification);
        }
        self.previous = if proposal.replacements.is_empty() {
            proposal.desired
        } else {
            proposal.surviving().cloned().collect()
        };
        self.replacements.clear();
        Ok(())
    }
}
