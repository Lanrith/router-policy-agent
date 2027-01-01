//! Operator-supplied inventories are compared offline. They never become
//! policy or mutate Lanrith. A preview binds the exact evidence and owner.
mod admission;
use crate::{
    compile::recompute,
    config::{Config, Mode, is_digest},
};
pub use admission::AdmissionReview;
use evidence::{
    binding::Binding,
    digest,
    directory::{Records, Snapshot},
    identifier,
};
use policy::{
    decision::{Baseline, Contribution, Decision, Initiation, decide},
    timing::Clock,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub name: String,
    pub before_unknown_account: String,
    pub before_disabled_account: String,
    pub before_invalid_assignment: String,
    pub before_outage: String,
    pub before_placement: String,
    pub before_ordinary_access: String,
    pub before_rejection: String,
    pub supplies_selector: bool,
    pub has_cache_proof: bool,
    pub distinguishes_rejection_causes: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub previous_image: String,
    pub legacy_ldap_placement: Vec<String>,
    pub delegation_rules: Vec<String>,
    pub previously_ignored_groups: Vec<String>,
    pub implicit_restrictions: Vec<String>,
    pub scopes: Vec<Scope>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub flow: Initiation,
    pub previously_allowed: bool,
    /// Ordered result for every representation including subsequent checks.
    pub independent: Vec<Baseline>,
    pub path_verified: bool,
    pub translations: Vec<crate::flow::Translation>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub schema: u8,
    pub inventory: Inventory,
    pub admission: AdmissionReview,
    pub config: Config,
    pub now: Clock,
    pub directory_started_ms: u64,
    pub records: Records,
    pub bindings: Vec<Binding>,
    pub cases: Vec<Case>,
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("preview_incomplete")]
pub struct Incomplete;

fn summary(grant: &Contribution) -> Value {
    json!({
        "group":grant.provenance.group_id, "revision":grant.provenance.revision,
        "rule":grant.provenance.rule_id, "episode":digest(&serde_json::to_vec(&grant.provenance.episode).expect("typed evidence")),
        "service":grant.rule.service(), "direction":grant.rule.direction(),
        "peer":grant.rule.peer(), "expires_ms":grant.deadline.utc_ms()
    })
}

impl Case {
    pub fn valid(&self) -> bool {
        identifier(&self.name)
            && self.flow.source.valid()
            && self.flow.destination.valid()
            && self.flow.transport.valid_for(self.flow.destination.address)
            && self.translations.len() <= 8
            && self.independent.len() == self.translations.len() + 1
    }

    pub fn explain(&self, grants: &[Contribution], now: Clock) -> Value {
        let owner = self
            .independent
            .iter()
            .copied()
            .find(|state| !matches!(state, Baseline::Unmatched | Baseline::Allow))
            .unwrap_or(if self.independent.contains(&Baseline::Unmatched) {
                Baseline::Unmatched
            } else {
                Baseline::Allow
            });
        let predicted = decide(owner, self.path_verified, &self.flow, grants, now);
        let (basis, allowed) = match predicted {
            Decision::Original(Baseline::Allow) => ("static", true),
            Decision::Original(Baseline::Unmatched) if !self.path_verified => {
                ("unsupported_path", false)
            }
            Decision::Original(Baseline::Unmatched) => ("fallback", false),
            Decision::Original(_) => ("veto", false),
            Decision::Dynamic(_) => ("dynamic", true),
        };
        let mut contributors = grants.iter().filter(|grant| grant.permits(&self.flow, now));
        let details: Vec<_> = contributors.by_ref().take(64).map(summary).collect();
        json!({
            "case":self.name, "flow":self.flow,"translations":self.translations,
            "independent":self.independent, "path_verified":self.path_verified,
            "before_allowed":self.previously_allowed, "predicted_allowed":allowed,
            "newly_reachable":allowed && !self.previously_allowed,
            "basis":basis, "matching_contributions":details,"truncated":contributors.next().is_some(),
            "packet_observation":"unknown"
        })
    }
}

impl Preview {
    pub fn run(self) -> Result<Value, Incomplete> {
        let config = &self.config;
        let site = config.installation.as_ref().ok_or(Incomplete)?;
        let profile = config.validate().ok().flatten().ok_or(Incomplete)?;
        let inventory = &self.inventory;
        let names: BTreeSet<_> = self.cases.iter().map(|case| &case.name).collect();
        let scopes: BTreeSet<_> = inventory.scopes.iter().map(|s| &s.name).collect();
        if self.schema != 1
            || config.mode != Mode::Shadow
            || site.migration.is_some()
            || !is_digest(&inventory.previous_image)
            || self.directory_started_ms > self.now.utc_ms
            || self.now.utc_ms - self.directory_started_ms >= profile.timing().lifetime_ms
            || !(1..=256).contains(&self.cases.len())
            || names.len() != self.cases.len()
            || self.cases.iter().any(|c| !c.valid())
            || self.bindings.len() > 32768
            || inventory.scopes.is_empty()
            || scopes.len() != inventory.scopes.len()
            || site
                .topology
                .ports
                .iter()
                .any(|p| !scopes.contains(&p.attachment))
            || inventory.scopes.iter().any(|s| {
                [
                    &s.name,
                    &s.before_unknown_account,
                    &s.before_disabled_account,
                    &s.before_invalid_assignment,
                    &s.before_outage,
                    &s.before_placement,
                    &s.before_ordinary_access,
                    &s.before_rejection,
                ]
                .iter()
                .any(|v| !identifier(v))
            })
            || [
                &inventory.legacy_ldap_placement,
                &inventory.delegation_rules,
                &inventory.previously_ignored_groups,
                &inventory.implicit_restrictions,
            ]
            .iter()
            .any(|v| v.len() > 8192 || v.iter().any(|entry| !identifier(entry)))
        {
            return Err(Incomplete);
        }
        let after = self.admission.describe(&site.topology, &inventory.scopes)?;
        let input = digest(&serde_json::to_vec(&self).map_err(|_| Incomplete)?);
        let snapshot = Snapshot::complete(
            site.issuer.clone(),
            self.directory_started_ms,
            site.directory_authority.clone(),
            None,
            self.records,
        )
        .map_err(|_| Incomplete)?;
        // Include dormant and previously ignored rules, even when no live
        // binding is present in the operator's flow samples.
        let mut warnings = Vec::new();
        let mut risk_count = 0;
        for group in &snapshot.records().groups {
            if let Ok(document) = group.document.parse() {
                for rule in document.rules() {
                    let risks = rule.warnings();
                    if !risks.is_empty() {
                        risk_count += 1;
                        if warnings.len() < 512 {
                            warnings
                                .push(json!({"group":group.id,"rule":rule.id(),"warnings":risks}));
                        }
                    }
                }
            }
        }
        let (grants, report) = recompute(
            site,
            profile,
            &crate::compile::Directory::new(snapshot),
            &self.bindings,
            &[],
            self.now,
        )
        .map_err(|_| Incomplete)?;
        let cases: Vec<_> = self
            .cases
            .iter()
            .map(|case| case.explain(&grants, self.now))
            .collect();
        let missing_selectors: Vec<_> = inventory
            .scopes
            .iter()
            .filter(|s| !s.supplies_selector)
            .map(|s| &s.name)
            .collect();
        let mut preview = json!({
            "schema":1, "owner_revision":site.owner_revision,"input_sha256":input,
            "inventory":inventory,"admission_after":after, "report":report,
            "risk_count":risk_count,"risks_truncated":warnings.len() < risk_count,"risks":warnings,"cases":cases,"missing_selectors":missing_selectors,
            "scope":"supplied_cases_only", "owner_rules_changed":false,
            "unsupported_paths":self.cases.iter().filter(|c|!c.path_verified).count(),
            "newly_reachable":cases.iter().filter(|v|v["newly_reachable"]==true).count()
        });
        let hash = digest(&serde_json::to_vec(&preview).map_err(|_| Incomplete)?);
        preview["preview_sha256"] = hash.into();
        Ok(preview)
    }
}
