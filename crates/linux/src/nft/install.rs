//! A bank is unreachable until both guards and the revision are published
//! in the same generation-checked kernel transaction. Each dump is taken
//! through a new kernel socket independently of the write acknowledgement.
use super::{
    Error, Result, generation,
    objects::{Bank, Element, Manifest, ROLES, Role, Table, Transaction, valid_duration},
    plane::{Plane, Routes},
    seal::Seal,
};
use crate::{
    clock,
    writer::{Outcome, Publish, Readback},
};
use policy::timing::{Clock, Profile};
use reconcile::{config::Installation, engine::Revision};

const ELEMENTS_PER_BATCH: usize = 192;
const WINDOWS: [Role; 2] = [Role::Window(Table::Inet), Role::Window(Table::Egress)];
const GATES: [Role; 2] = [Role::Gate(Table::Inet), Role::Gate(Table::Egress)];

fn advance(before: u32, transaction: Transaction) -> Result<u32> {
    let after = transaction.commit()?;
    if after != before.wrapping_add(1) || after == 0 {
        return Err(Error::Generation);
    }
    Ok(after)
}

fn ensure(expected: u32) -> Result<()> {
    if generation() != Ok(expected) {
        return Err(Error::Generation);
    }
    Ok(())
}

pub(super) fn marker(rev: Revision) -> Vec<u8> {
    [
        rev.writer_epoch.to_be_bytes(),
        rev.generation.to_be_bytes(),
        rev.topology_generation.to_be_bytes(),
    ]
    .concat()
}

pub fn empty(seal: &Seal) -> Result<Readback> {
    let expected = seal.inspect()?;
    for bank in [Bank::A, Bank::B] {
        for role in GATES {
            if !role.dump(bank)?.is_empty() {
                return Err(Error::Verification);
            }
        }
    }
    ensure(expected)?;
    Ok(Readback {
        outcome: Outcome::Empty,
        revision: None,
        entries: 0,
        remaining_ms: 0,
        inspected_ms: clock::sample().utc_ms,
        unsupported: 0,
    })
}

pub fn withdraw(seal: &Seal) -> Result<Readback> {
    let expected = seal.inspect()?;
    let mut transaction = Transaction::new(expected)?;
    for bank in [Bank::A, Bank::B] {
        for role in GATES.into_iter().chain(WINDOWS) {
            transaction.clear(bank, role)?;
        }
    }
    // An empty flush alone need not advance the kernel's generation.
    // This unreachable marker fences already prepared activations.
    transaction.clear(Bank::A, Role::Revision)?;
    transaction.insert(
        Bank::A,
        Role::Revision,
        &[Element::plain(vec![0; 24], clock::boot_ms() + 1000)],
        50,
    )?;
    advance(expected, transaction)?;
    empty(seal)
}

struct Active {
    revision: Revision,
    until: u64,
    bank: Bank,
    generation: u32,
    plane: Plane,
    manifest: Manifest,
}

impl Active {
    fn inspect_at(&self, expected_generation: u32, margin: u64) -> Result<Readback> {
        ensure(expected_generation)?;
        let mut remaining_ms = u64::MAX;
        for role in GATES.into_iter().chain(WINDOWS).chain([Role::Revision]) {
            let start = clock::boot_ms();
            let entries = role.dump(self.bank)?;
            let end = clock::boot_ms();
            let [entry] = entries.as_slice() else {
                return Err(Error::Verification);
            };
            let expected = if role == Role::Revision {
                marker(self.revision)
            } else {
                vec![0; 4]
            };
            if entry.key != expected || !valid_duration(self.until, entry.until, start, end, margin)
            {
                return Err(Error::Verification);
            }
            remaining_ms = remaining_ms.min(entry.until);
        }
        for role in GATES {
            if !role.dump(self.bank.other())?.is_empty() {
                return Err(Error::Verification);
            }
        }
        self.manifest.verify(self.bank, margin)?;
        ensure(expected_generation)?;
        let now = clock::sample();
        remaining_ms = remaining_ms.min(self.until.saturating_sub(now.boot_ms + margin));
        if remaining_ms == 0 {
            return Err(Error::InspectionTimeout);
        }
        Ok(Readback {
            outcome: Outcome::Verified,
            revision: Some(self.revision),
            remaining_ms,
            inspected_ms: now.utc_ms,
            entries: self.plane.count(),
            unsupported: self.plane.unsupported,
        })
    }

    // Always arm the inactive bank. Neither gate is reachable yet.
    // A late scheduling wakeup before the actual send is detected from
    // kernel readback, before an activation could expose the bank.
    fn arm(&mut self, margin: u64, condition: &Element) -> Result<()> {
        let mut tx = Transaction::new(self.generation)?;
        for role in GATES.into_iter().chain(WINDOWS) {
            tx.clear(self.bank, role)?;
        }
        // A separate, unreachable sentinel makes the last time check a
        // kernel precondition. A task paused between userspace validation
        // and send cannot issue a late activation after an evidence gap.
        tx.clear(self.bank, Role::Revision)?;
        tx.insert(
            self.bank,
            Role::Revision,
            std::slice::from_ref(condition),
            margin,
        )?;
        for role in WINDOWS {
            tx.insert(
                self.bank,
                role,
                &[Element::plain(vec![0; 4], self.until)],
                margin,
            )?;
        }
        self.generation = advance(self.generation, tx)?;
        for role in WINDOWS.into_iter().chain([Role::Revision]) {
            let start = clock::boot_ms();
            let proof = role.dump(self.bank)?;
            let [entry] = proof.as_slice() else {
                return Err(Error::Guard);
            };
            let (expected, until) = if role == Role::Revision {
                (condition.key.as_slice(), condition.until)
            } else {
                (&[0_u8; 4][..], self.until)
            };
            if entry.key != expected
                || !valid_duration(until, entry.until, start, clock::boot_ms(), margin)
            {
                return Err(Error::Guard);
            }
        }
        ensure(self.generation)
    }

    fn stage(&mut self, margin: u64, reserve_until: u64) -> Result<()> {
        for role in ROLES {
            if matches!(role, Role::Window(_) | Role::Gate(_) | Role::Revision) {
                continue;
            }
            let (remove, add) = self
                .manifest
                .changes(self.bank, role, margin, reserve_until)?;
            let desired = self.manifest.0.get(&role).map_or(&[][..], Vec::as_slice);
            // Repeated small interval deletions rebuild the kernel's lookup
            // structure for each batch. For a large contraction, replace
            // just this unreachable set and restore every survivor. Keep the
            // active bank and the independent flow ledger untouched.
            let rebuild = remove.len() > ELEMENTS_PER_BATCH && remove.len() > desired.len();
            if rebuild {
                if clock::boot_ms() + margin >= self.until {
                    return Err(Error::Staging);
                }
                let mut tx = Transaction::new(self.generation)?;
                tx.clear(self.bank, role)?;
                self.generation = advance(self.generation, tx)?;
            }
            let deletions = if rebuild { &[][..] } else { remove.as_slice() };
            let additions = if rebuild { desired } else { add.as_slice() };
            for (insert, items) in [(false, deletions), (true, additions)] {
                for batch in items.chunks(ELEMENTS_PER_BATCH) {
                    if clock::boot_ms() + margin >= self.until {
                        return Err(Error::Staging);
                    }
                    let mut tx = Transaction::new(self.generation)?;
                    if insert {
                        tx.insert(self.bank, role, batch, margin * 2)?;
                    } else {
                        tx.remove(self.bank, role, batch)?;
                    }
                    self.generation = advance(self.generation, tx)?;
                }
            }
        }
        self.manifest.verify(self.bank, margin)?;
        ensure(self.generation)
    }

    fn activate(&mut self, margin: u64, condition: &Element, prior: Option<&Active>) -> Result<()> {
        let mut tx = Transaction::new(self.generation)?;
        // DELSETELEM with an explicit key must succeed in the same batch
        // as activation. Flushing the set would also succeed on absence.
        tx.remove(self.bank, Role::Revision, std::slice::from_ref(condition))?;
        if self.plane.continuity.is_some() {
            let prior = prior.ok_or(Error::Generation)?;
            if prior.bank != self.bank.other() {
                return Err(Error::Generation);
            }
            for role in WINDOWS.into_iter().chain(GATES) {
                tx.remove(prior.bank, role, &[Element::plain(vec![0; 4], prior.until)])?;
            }
            tx.remove(
                prior.bank,
                Role::Revision,
                &[Element::plain(marker(prior.revision), prior.until)],
            )?;
        } else {
            for role in GATES.into_iter().chain(WINDOWS).chain([Role::Revision]) {
                tx.clear(self.bank.other(), role)?;
            }
        }
        let version = Element::plain(marker(self.revision), self.until);
        tx.insert(self.bank, Role::Revision, &[version], margin)?;
        for gate in GATES {
            tx.insert(
                self.bank,
                gate,
                &[Element::plain(vec![0; 4], self.until)],
                margin,
            )?;
        }
        let expected = self.generation;
        self.generation = match advance(expected, tx) {
            Ok(next) => next,
            // A lost acknowledgement is not grounds to resubmit. Treat
            // only a complete independent read of that exact revision as success.
            Err(_) if generation() == Ok(expected.wrapping_add(1)) => expected.wrapping_add(1),
            Err(error) => return Err(error),
        };
        Ok(())
    }
}

pub struct Backend {
    seal: Seal,
    site: Installation,
    profile: Profile,
    last: Option<Revision>,
    current: Option<Active>,
}

impl Backend {
    pub fn open(seal: Seal, site: Installation, profile: Profile) -> Result<Self> {
        withdraw(&seal)?;
        Ok(Self {
            seal,
            site,
            profile,
            current: None,
            last: None,
        })
    }
    pub fn inspect(&self) -> Result<Readback> {
        if let Some(active) = &self.current {
            active.inspect_at(self.seal.inspect()?, self.profile.timing().timer_error_ms)
        } else {
            empty(&self.seal)
        }
    }
    pub fn clear(&mut self) -> Result<Readback> {
        self.current = None;
        withdraw(&self.seal)
    }
    pub fn publish<G>(
        &mut self,
        request: &Publish,
        routes: &Routes,
        mut check: impl FnMut() -> Result<Clock>,
        issue: impl FnMut() -> Result<u32>,
        enter: impl FnOnce() -> Result<G>,
    ) -> Result<Readback> {
        let now = check()?;
        request.validate(&self.site, self.profile, self.last, now)?;
        routes.validate(&self.site, self.profile, now, &self.seal.interfaces)?;
        let margin = self.profile.timing().timer_error_ms;
        self.last = Some(request.revision);
        let generation = self.seal.inspect()?;
        let prior = self.current.as_ref();
        if let Some(active) = prior.filter(|active| active.generation != generation) {
            // Owner lease updates and abandoned staging both advance the
            // namespace generation. The immutable program was checked
            // above. Revalidate the entire live manifest and both gates
            // before allowing any old flow identity to cross that change.
            active.inspect_at(generation, margin)?;
        }
        let prior = prior.filter(|active| active.until > now.boot_ms + 2 * margin);
        let plane = Plane::project(
            request,
            routes,
            now,
            self.profile,
            prior.map(|a| &a.plane),
            issue,
        )?;
        let manifest = plane.manifest()?;
        let bank = self.current.as_ref().map_or(Bank::A, |a| a.bank.other());
        let until = self
            .profile
            .guard(request.anchor)
            .earlier(self.profile.guard(routes.sampled))
            .boot_ms();
        let mut next = Active {
            revision: request.revision,
            until,
            bank,
            generation,
            plane,
            manifest,
        };
        let freshest_commit = request
            .grants
            .iter()
            .map(|grant| now.boot_ms.saturating_add(grant.remaining(now)))
            .chain(next.plane.continuity)
            .fold(until, u64::min);
        let condition = Element::plain(vec![0; 24], freshest_commit);
        next.arm(margin, &condition)?;
        // Check pending negative evidence after the independent kernel
        // window is armed and again after any expensive staging.
        check()?;
        next.stage(
            margin,
            until.saturating_add(self.profile.timing().withdrawal_ms * 2),
        )
        .map_err(|error| match error {
            // An element ran out of time in the unreachable bank.
            Error::ElementTimeout => Error::Superseded,
            other => other,
        })?;
        let activation = enter()?;
        let fresh = check()?;
        fresh.check(now, self.profile).map_err(|_| Error::Clock)?;
        if request
            .grants
            .iter()
            .any(|g| g.remaining(fresh) <= 2 * margin)
        {
            return Err(Error::Superseded);
        }
        if fresh.boot_ms + margin >= until
            || next.plane.continuity.is_some_and(|end| {
                end.min(prior.map_or(0, |a| a.until)) <= fresh.boot_ms + 2 * margin
            })
        {
            return Err(Error::ActivationTimeout);
        }
        next.activate(margin, &condition, prior)?;
        // Check immediately on activation, before the potentially large
        // readback. New input after this point cannot change what was
        // current at commit, or move the guard past its original cutoff.
        // An ambiguous activation still requires withdrawal.
        check().map_err(|error| match error {
            Error::Superseded => Error::ActivationSuperseded,
            other => other,
        })?;
        drop(activation);
        let inspected = next.inspect_at(next.generation, margin)?;
        self.current = Some(next);
        Ok(inspected)
    }
}
