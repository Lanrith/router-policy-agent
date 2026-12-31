//! Recompute independent contributions without expanding a network into hosts.
use crate::config::Installation;
use evidence::{
    binding::{Binding, Index},
    directory::{Device, Snapshot},
};
use policy::{
    Peer, Rule,
    decision::{Contribution, Provenance},
    timing::{Clock, Deadline, Observation, Profile},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Report {
    pub groups: usize,
    pub invalid_groups: usize,
    pub invalid_fields: BTreeMap<String, usize>,
    pub expired_rules: usize,
    pub inactive_rules: usize,
    pub risk_counts: BTreeMap<String, usize>,
    pub stale_bindings: usize,
    pub unqualified_bindings: usize,
    pub contributions: usize,
    pub overflow: bool,
}

struct Candidate<'a> {
    binding: &'a Binding,
    device: &'a Device,
    lease: Deadline,
}

struct ValidatedRule {
    rule: Arc<Rule>,
    deadline: Deadline,
}

struct ValidatedGroup<'a> {
    id: &'a str,
    revision: String,
    members: &'a BTreeSet<String>,
    rules: Vec<ValidatedRule>,
}

struct Parsed {
    revision: String,
    rules: Result<Vec<Arc<Rule>>, policy::schema::Invalid>,
}

/// A per-snapshot parse cache. No timing, applicability or authorization
/// survives a recomputation, even when no directory data has changed.
pub(crate) struct Directory {
    pub snapshot: Snapshot,
    groups: Vec<Arc<Parsed>>,
}

impl Directory {
    pub fn new(snapshot: Snapshot) -> Self {
        // Only byte-identical documents of the same variant share an AST.
        // Membership, group identity, applicability and time stay independent.
        let mut parsed = HashMap::new();
        let groups = snapshot
            .records()
            .groups
            .iter()
            .map(|g| {
                Arc::clone(parsed.entry(&g.document).or_insert_with(|| {
                    Arc::new(Parsed {
                        revision: g.document.revision(),
                        rules: g
                            .document
                            .parse()
                            .map(|group| group.rules().iter().cloned().map(Arc::new).collect()),
                    })
                }))
            })
            .collect();
        Self { snapshot, groups }
    }
}

fn groups<'a>(
    source: &'a Directory,
    index: &Index<'_>,
    now: Clock,
    profile: Profile,
    report: &mut Report,
) -> Vec<ValidatedGroup<'a>> {
    let snapshot = &source.snapshot;
    let mut groups = Vec::new();
    let directory = Observation {
        observed_ms: snapshot.started_ms(),
        valid_until_ms: None,
    };
    for (group, cached) in snapshot.records().groups.iter().zip(&source.groups) {
        report.groups += 1;
        let parsed = match &cached.rules {
            Ok(group) => group,
            Err(error) => {
                report.invalid_groups += 1;
                *report.invalid_fields.entry(error.to_string()).or_default() += 1;
                continue;
            }
        };
        let mut rules = Vec::new();
        for rule in parsed {
            for risk in rule.warnings() {
                *report.risk_counts.entry(risk.into()).or_default() += 1;
            }
            if let Peer::Network(name) = rule.peer()
                && !index.has_network(name)
            {
                report.inactive_rules += 1;
                continue;
            }
            let Ok(deadline) = profile.lease(now, &[directory], rule.expires_ms()) else {
                report.expired_rules += 1;
                continue;
            };
            if !profile.stageable(deadline, now) {
                report.expired_rules += 1;
                continue;
            }
            rules.push(ValidatedRule {
                rule: Arc::clone(rule),
                deadline,
            });
        }
        if !rules.is_empty() {
            groups.push(ValidatedGroup {
                id: &group.id,
                revision: cached.revision.clone(),
                members: &group.members,
                rules,
            });
        }
    }
    groups
}

fn candidates<'a>(
    snapshot: &'a Snapshot,
    bindings: &'a [Binding],
    now: Clock,
    profile: Profile,
    report: &mut Report,
) -> BTreeMap<&'a str, Vec<Candidate<'a>>> {
    let mut result = BTreeMap::<&str, Vec<Candidate<'_>>>::new();
    let identities = snapshot.records().unique_devices();
    for binding in bindings {
        let Some(Some(device)) = identities.get(binding.device_key.as_str()) else {
            report.unqualified_bindings += 1;
            continue;
        };
        if device.mac != binding.mac {
            report.unqualified_bindings += 1;
            continue;
        }
        let Ok(lease) = profile.lease(now, &binding.observations, None) else {
            report.stale_bindings += 1;
            continue;
        };
        if !profile.stageable(lease, now) {
            report.stale_bindings += 1;
            continue;
        }
        result.entry(&device.id).or_default().push(Candidate {
            binding,
            device,
            lease,
        });
    }
    result
}

fn build(
    issuer: &str,
    group: &ValidatedGroup<'_>,
    rule: &ValidatedRule,
    candidate: &Candidate<'_>,
) -> Contribution {
    Contribution {
        provenance: Provenance {
            issuer: issuer.into(),
            group_id: group.id.into(),
            revision: group.revision.clone(),
            rule_id: rule.rule.id().into(),
            episode: candidate.binding.episode(&candidate.device.id),
        },
        device: candidate.binding.endpoint.clone(),
        rule: Arc::clone(&rule.rule),
        deadline: rule.deadline.earlier(candidate.lease),
    }
}

/// Keep only exact survivors when all additions cannot fit. This pass is
/// bounded by the old generation, even for a very large membership product.
fn survivors(
    issuer: &str,
    groups: &[ValidatedGroup<'_>],
    bindings: &BTreeMap<&str, Vec<Candidate<'_>>>,
    previous: &[Contribution],
) -> Vec<Contribution> {
    let by_id: BTreeMap<_, _> = groups.iter().map(|group| (group.id, group)).collect();
    let mut retained = Vec::new();
    for item in previous {
        let id = &item.provenance;
        let Some(group) = by_id.get(id.group_id.as_str()) else {
            continue;
        };
        if group.revision != id.revision || !group.members.contains(&id.episode.device_id) {
            continue;
        }
        let Some(rule) = group.rules.iter().find(|rule| rule.rule.id() == id.rule_id) else {
            continue;
        };
        let Some(addresses) = bindings.get(id.episode.device_id.as_str()) else {
            continue;
        };
        let Some(binding) = addresses.iter().find(|c| {
            c.binding.endpoint == item.device && c.binding.episode(&c.device.id) == id.episode
        }) else {
            continue;
        };
        retained.push(build(issuer, group, rule, binding));
    }
    retained
}

pub(crate) fn recompute(
    site: &Installation,
    profile: Profile,
    source: &Directory,
    bindings: &[Binding],
    previous: &[Contribution],
    now: Clock,
) -> Result<(Vec<Contribution>, Report), evidence::binding::Issue> {
    let index = site.topology.index()?;
    let mut report = Report::default();
    let snapshot = &source.snapshot;
    let valid = groups(source, &index, now, profile, &mut report);
    let eligible = candidates(snapshot, bindings, now, profile, &mut report);
    let mut output = Vec::new();
    'all: for group in &valid {
        for id in group.members {
            let Some(addresses) = eligible.get(id.as_str()) else {
                continue;
            };
            if output.len() + addresses.len() * group.rules.len() > site.capacity {
                report.overflow = true;
                output = survivors(snapshot.issuer(), &valid, &eligible, previous);
                break 'all;
            }
            for address in addresses {
                for rule in &group.rules {
                    output.push(build(snapshot.issuer(), group, rule, address));
                }
            }
        }
    }
    report.contributions = output.len();
    Ok((output, report))
}
