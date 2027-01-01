use evidence::{
    binding::{Binding, Network, Port, Topology},
    digest,
    directory::{Device, Document, Membership, Records, Snapshot},
    radius::Checkpoint,
};
use policy::{
    decision::{Attachment, Baseline, Endpoint, Initiation, Location, Transport},
    timing::{Clock, Observation, Timing},
};
use reconcile::{
    config::{Config, Installation, Mode},
    engine::{Collection, Engine, Error, Proposal},
    flow::*,
    state::Store,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
};

const MAC: &str = "02:00:00:00:00:42";
fn at(t: u64) -> Clock {
    Clock {
        utc_ms: 100_000 + t,
        boot_ms: 1_000 + t,
    }
}
fn link(network: &str) -> Attachment {
    Attachment {
        network: network.into(),
        interface: format!("lan-{network}"),
        parent: "lan".into(),
        routing_domain: 1,
        incarnation: 42,
        vlan: if network == "home" { 10 } else { 20 },
    }
}
fn site(capacity: usize) -> Installation {
    Installation {
        owner_revision: digest(b"owner"),
        issuer: "directory".into(),
        directory_authority: digest(b"source"),
        nas_interval_ms: 60_000,
        topology: Topology {
            schema: 1,
            generation: 4,
            networks: ["devices", "home"]
                .map(|name| Network {
                    link: link(name),
                    subnet_id: None,
                    prefixes: vec![
                        if name == "home" {
                            "10.10.0.0/16"
                        } else {
                            "10.20.0.0/16"
                        }
                        .parse()
                        .unwrap(),
                    ],
                })
                .to_vec(),
            ports: vec![Port {
                nas_id: "switch".into(),
                attachment: "port".into(),
                networks: BTreeSet::from(["devices".into()]),
            }],
        },
        capacity,
        timing: Timing::default(),
        migration: None,
    }
}
fn engine(capacity: usize) -> Engine {
    Engine::start(
        Config {
            schema: 1,
            mode: Mode::Shadow,
            installation: Some(site(capacity)),
        },
        at(0),
        None,
    )
    .unwrap()
}
fn device() -> Endpoint {
    Endpoint {
        address: "10.20.0.42".parse().unwrap(),
        location: Location::Network {
            link: link("devices"),
            prefix: "10.20.0.0/16".parse().unwrap(),
            mac: MAC.into(),
        },
    }
}
fn evidence() -> Observation {
    Observation {
        observed_ms: 100_000,
        valid_until_ms: Some(175_000),
    }
}
fn sample(t: u64) -> Collection {
    Collection {
        schema: 1,
        topology_generation: 4,
        facts_sequence: t,
        anchor: at(t),
        issues: BTreeMap::new(),
        checkpoint: Checkpoint {
            epoch: "journal".into(),
            cursor: t,
            chain: digest(&t.to_be_bytes()),
            retired: Default::default(),
        },
        bindings: vec![Binding {
            device_key: "camera".into(),
            mac: MAC.parse().unwrap(),
            admission_id: "login".into(),
            nas: "switch".into(),
            nas_epoch: "boot".into(),
            session: "s1".into(),
            attachment: "port".into(),
            generation: 1,
            endpoint: device(),
            observations: vec![evidence(); 4],
        }],
    }
}
fn rule(id: &str, peer: Value) -> Value {
    json!({"id":id,"direction":"to_device","peer":peer,"protocol":"tcp","ports":[443],"reason":"fixture"})
}
fn group(name: &str, rules: Vec<Value>) -> Membership {
    Membership {
        id: name.into(),
        members: BTreeSet::from(["device".into()]),
        document: Document::Policy(json!({"schema_version":3,"rules":rules}).to_string()),
    }
}
fn snapshot(t: u64, groups: Vec<Membership>) -> Snapshot {
    Snapshot::complete(
        "directory".into(),
        at(t).utc_ms,
        digest(b"source"),
        Some(t),
        Records {
            devices: vec![Device {
                id: "device".into(),
                key: "camera".into(),
                mac: MAC.parse().unwrap(),
                active: true,
            }],
            groups,
        },
    )
    .unwrap()
}
fn valid() -> Membership {
    group("a", vec![rule("443", json!({"network":"home"}))])
}
fn prepared(engine: &mut Engine, t: u64, groups: Vec<Membership>) -> Proposal {
    engine.directory(snapshot(t, groups), at(t)).unwrap();
    engine.collect(sample(t), at(t)).unwrap();
    engine.prepare(at(t)).unwrap()
}

#[test]
fn t03_t05_group_invalidation_scope_and_stale_proposal() {
    let mut engine = engine(12);
    let mixed = group(
        "b",
        vec![
            rule("bad", json!({"network":"missing"})),
            rule("other", json!({"cidr":"::/0"})),
        ],
    );
    let old = prepared(&mut engine, 1, vec![valid(), mixed]);
    assert_eq!(old.desired.len(), 2);
    assert_eq!(old.report.inactive_rules, 1);
    let malformed = group(
        "b",
        vec![
            rule("valid", json!({"internet":true})),
            json!({"invalid":true}),
        ],
    );
    let new = prepared(&mut engine, 2, vec![malformed, valid()]);
    assert_eq!(engine.check(&old, at(2)), Err(Error::Superseded));
    assert_eq!(new.report.invalid_groups, 1);
    assert_eq!(new.desired.len(), 1);
    assert_eq!(engine.check(&new, at(1952)), Err(Error::Expired));
    let empty = prepared(&mut engine, 3, vec![]);
    assert!(empty.desired.is_empty());
    assert_eq!(
        engine.directory(snapshot(1, vec![valid()]), at(4)),
        Err(Error::Directory)
    );
}

#[test]
fn t05_t08_replacement_requires_retirement_and_clock_recovery_needs_fresh_inputs() {
    let mut engine = engine(5);
    let first = prepared(&mut engine, 1, vec![valid()]);
    engine.finish(first, at(1), None).unwrap();
    let mut batch = sample(2);
    batch.bindings[0].admission_id = "new".into();
    batch.bindings[0].generation = 2;
    engine.collect(batch, at(2)).unwrap();
    let next = engine.prepare(at(2)).unwrap();
    assert_eq!(next.surviving().count(), 0);
    assert_eq!(next.desired.len(), 1);
    engine.finish(next, at(2), None).unwrap();
    engine.collect(sample(3), at(3)).unwrap();
    assert!(engine.prepare(at(3)).unwrap().desired.is_empty());
    assert_eq!(engine.observe_clock(at(0)), Err(Error::Clock));
    assert!(engine.current().is_empty());
    assert!(matches!(engine.prepare(at(4)), Err(Error::Waiting)));
}

#[test]
fn t11_overflow_keeps_exact_survivors_and_honors_simultaneous_removal() {
    let mut engine = engine(2);
    let old = group("old", vec![rule("old", json!({"internet":true}))]);
    let first = prepared(&mut engine, 1, vec![old, valid()]);
    engine.finish(first, at(1), None).unwrap();
    let excess = group(
        "add",
        vec![
            rule("new", json!({"internet":true})),
            rule("new2", json!({"internet":true})),
        ],
    );
    let next = prepared(&mut engine, 2, vec![valid(), excess]);
    assert!(next.report.overflow);
    assert_eq!(next.desired.len(), 1);
    assert_eq!(next.desired[0].provenance.group_id, "a");
}

#[test]
fn t08_persistence_excludes_positives_and_rejects_rollback_and_competing_writers() {
    let root = std::env::temp_dir().join(format!("policy-checkpoint-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Store::resume(&root).is_err());
    Store::initialize(&root, 42).unwrap();
    let old = fs::read(root.join("state")).unwrap();
    let (mut store, mut state) = Store::resume(&root).unwrap();
    assert!(Store::resume(&root).is_err());
    state.journal = Some(sample(3).checkpoint);
    state.generation += 1;
    store.persist(&state).unwrap();
    assert!(store.persist(&state).is_err());
    drop(store);
    let bytes = fs::read_to_string(root.join("state")).unwrap();
    assert!(!bytes.contains(MAC) && !bytes.contains("permissions") && !bytes.contains("bindings"));
    let (mut store, mut committed) = Store::resume(&root).unwrap();
    assert_eq!(state, committed);
    fs::write(root.join("staged"), b"blocked").unwrap();
    committed.generation += 1;
    assert!(store.persist(&committed).is_err());
    drop(store);
    fs::write(root.join("state"), old).unwrap();
    assert!(Store::resume(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

fn tcp(port: u16) -> Transport {
    Transport::Tcp {
        source: 50_000.try_into().unwrap(),
        destination: port.try_into().unwrap(),
    }
}
fn native() -> Path {
    let peer = Endpoint {
        address: "10.10.0.2".parse().unwrap(),
        location: Location::Network {
            link: link("home"),
            prefix: "10.10.0.0/16".parse().unwrap(),
            mac: "02:00:00:00:00:99".into(),
        },
    };
    let tuple = Tuple {
        source: peer.address,
        destination: device().address,
        transport: tcp(443),
    };
    Path {
        initiation: Initiation {
            source: peer,
            destination: device(),
            transport: tuple.transport,
        },
        first: Leg {
            tuple,
            ingress: "lan-home".into(),
            egress: "lan-devices".into(),
            connection: 12,
            zone: 0,
        },
        translations: vec![],
        route_generation: 4,
        source_episode: 0,
        destination_episode: 1,
    }
}
fn proof(path: &Path) -> PathEvidence {
    PathEvidence {
        verified_mappings: path.translations.clone(),
        independent: vec![Baseline::Unmatched; 1 + path.translations.len()],
        observations: vec![evidence(); 1 + path.translations.len()],
        route_generation: 4,
        identity_verified: true,
        packet_valid: true,
        final_delivery_verified: true,
    }
}
fn ledger() -> Ledger {
    Ledger::new(Timing::default().validate(60_000).unwrap(), 64, 500).unwrap()
}

#[test]
fn t06_t09_no_reverse_initiation_or_inherited_permission_after_retirement() {
    let mut engine = engine(8);
    let plan = prepared(&mut engine, 1, vec![valid()]);
    let mut ledger = ledger();
    let mut path = native();
    let evidence = proof(&path);
    let reply = Packet::Reply {
        leg: 0,
        tuple: path.first.tuple.reply().unwrap(),
    };
    let new = Packet::New { syn_only: true };
    assert_eq!(
        ledger.evaluate(&path, &evidence, &reply, &plan, at(2)),
        Verdict::Fallback(Refusal::State)
    );
    assert!(matches!(
        ledger.evaluate(&path, &evidence, &new, &plan, at(2)),
        Verdict::Granted { .. }
    ));
    assert!(matches!(
        ledger.evaluate(&path, &evidence, &reply, &plan, at(3)),
        Verdict::Granted { .. }
    ));
    path.first.zone = 9;
    assert_eq!(
        ledger.evaluate(&path, &evidence, &reply, &plan, at(4)),
        Verdict::Fallback(Refusal::State)
    );
    path.first.zone = 0;
    let withdrawal = prepared(&mut engine, 5, vec![]);
    ledger.reconcile(&withdrawal, at(5));
    assert_eq!(ledger.count(), 0);
    let restored = prepared(&mut engine, 6, vec![valid()]);
    assert_eq!(
        ledger.evaluate(&path, &evidence, &reply, &restored, at(7)),
        Verdict::Fallback(Refusal::State)
    );
    path.destination_episode = 2;
    assert!(matches!(
        ledger.evaluate(&path, &evidence, &new, &restored, at(7)),
        Verdict::Fallback(_)
    ));
}

#[test]
fn t07_hairpin_real_destination_and_every_static_veto() {
    let mut engine = engine(8);
    let plan = prepared(&mut engine, 1, vec![valid()]);
    let mut path = native();
    let after = path.first.clone();
    path.first.tuple.destination = "192.0.2.7".parse().unwrap();
    path.first.tuple.transport = tcp(8443);
    path.translations.push(Mapping {
        kind: Translation::Hairpin,
        id: 7,
        generation: 1,
        before: path.first.clone(),
        after,
    });
    let new = Packet::New { syn_only: true };
    let mut ledger = ledger();
    let mut evidence = proof(&path);
    assert!(matches!(
        ledger.evaluate(&path, &evidence, &new, &plan, at(2)),
        Verdict::Granted { .. }
    ));
    for index in 0..2 {
        evidence.independent[index] = Baseline::Reject;
        assert_eq!(
            ledger.evaluate(&path, &evidence, &new, &plan, at(3)),
            Verdict::Independent(Baseline::Reject)
        );
        evidence.independent[index] = Baseline::Unmatched;
    }
    evidence.verified_mappings[0].id += 1;
    assert_eq!(
        ledger.evaluate(&path, &evidence, &new, &plan, at(4)),
        Verdict::Fallback(Refusal::Path)
    );
}

#[test]
fn t04_t08_journal_origin_change_withdraws_and_fences_earlier_epochs() {
    let mut engine = engine(5);
    let first = prepared(&mut engine, 1, vec![valid()]);
    engine.finish(first, at(1), None).unwrap();
    let mut next = sample(2);
    next.checkpoint.epoch = "replacement".into();
    next.checkpoint.cursor = 0;
    engine.collect(next, at(2)).unwrap();
    let revoked = engine.prepare(at(2)).unwrap();
    assert!(revoked.desired.is_empty());
    engine.finish(revoked, at(2), None).unwrap();
    assert!(engine.current().is_empty());
    let mut new = sample(3);
    new.checkpoint.epoch = "replacement".into();
    new.bindings[0].generation = 2;
    new.bindings[0].admission_id = "new".into();
    for proof in &mut new.bindings[0].observations {
        proof.observed_ms = at(3).utc_ms;
    }
    engine.collect(new, at(3)).unwrap();
    assert_eq!(engine.prepare(at(3)).unwrap().desired.len(), 1);
    assert_eq!(engine.collect(sample(4), at(4)), Err(Error::Collection));
}

#[test]
fn t08_durable_ack_before_first_read_and_no_write_on_identical_refresh() {
    let root = std::env::temp_dir().join(format!("policy-reservation-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    Store::initialize(&root, 23).unwrap();
    let mut site = site(10);
    site.migration = Some(reconcile::config::Migration {
        previous_image: digest(b"previous"),
        preview_sha256: digest(b"preview"),
        approved_owner_revision: site.owner_revision.clone(),
    });
    let config = Config {
        schema: 1,
        mode: Mode::Enforce,
        installation: Some(site),
    };
    let start =
        |t| Engine::start(config.clone(), at(t), Some(Store::resume(&root).unwrap())).unwrap();
    let mut owner = start(0);
    owner.collect(sample(1), at(1)).unwrap();
    assert!(matches!(owner.prepare(at(1)), Err(Error::Waiting)));
    drop(owner);
    let mut owner = start(2);
    assert_eq!(owner.history().journal.as_ref().unwrap().cursor, 1);
    assert!(owner.current().is_empty());
    owner.directory(snapshot(3, vec![valid()]), at(3)).unwrap();
    let mut fresh = sample(4);
    for proof in &mut fresh.bindings[0].observations {
        proof.observed_ms = at(4).utc_ms;
    }
    owner.collect(fresh.clone(), at(4)).unwrap();
    let one = owner.prepare(at(4)).unwrap();
    let revision = one.revision;
    owner.finish(one, at(4), Some(revision)).unwrap();
    let bytes = fs::read(root.join("state")).unwrap();
    fresh.anchor = at(5);
    fresh.facts_sequence = 5;
    owner.collect(fresh, at(5)).unwrap();
    let two = owner.prepare(at(5)).unwrap();
    assert_eq!(revision.generation + 1, two.revision.generation);
    assert_eq!(bytes, fs::read(root.join("state")).unwrap());
    drop(owner);
    let restarted = start(6);
    assert!(restarted.history().generation > two.revision.generation);
    assert!(restarted.current().is_empty());
    drop(restarted);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn t08_interrupted_transactions_recover_only_the_committed_negative_floor() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!("policy-cut-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    Store::initialize(&root, 42).unwrap();
    let prior = fs::read(root.join("state")).unwrap();
    let prior_floor = fs::read(root.join("floor")).unwrap();
    let (mut store, mut next) = Store::resume(&root).unwrap();
    next.journal = Some(sample(10).checkpoint);
    next.generation = 5;
    store.persist(&next).unwrap();
    drop(store);
    let target = fs::read(root.join("state")).unwrap();
    let floor = fs::read(root.join("floor")).unwrap();
    let put = |name: &str, data: &[u8]| {
        fs::write(root.join(name), data).unwrap();
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    };

    for (index, staged, hash) in [
        (&prior_floor, &target[..3], &floor[..0]),
        (&prior_floor, &target[..], &floor[..12]),
        (&prior_floor, &target[..], &floor[..]),
        (&floor, &target[..], &floor[..0]),
    ] {
        put("state", &prior);
        put("floor", index);
        put("staged", staged);
        if !hash.is_empty() {
            put("next-floor", hash);
        }
        let (store, restored) = Store::resume(&root).unwrap();
        assert_eq!(restored.generation, if index == &floor { 5 } else { 0 });
        assert_eq!(restored.journal.is_some(), index == &floor);
        assert!(!root.join("staged").exists());
        assert!(!root.join("next-floor").exists());
        drop(store);
        assert_eq!(Store::resume(&root).unwrap().1, restored);
    }

    put("state", &prior);
    put("staged", &target[..5]);
    assert!(Store::resume(&root).is_err());
    put("floor", &prior_floor);
    symlink("state", root.join("next-floor")).unwrap();
    assert!(Store::resume(&root).is_err());
    assert_eq!(fs::read(root.join("state")).unwrap(), prior);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn t08_rearm_cannot_inherit_a_previously_started_read_or_one_stale_proof() {
    for old in 0..4 {
        let mut owner = engine(4);
        let plan = prepared(&mut owner, 1, vec![valid()]);
        owner.finish(plan, at(1), None).unwrap();
        owner.invalidate_clock(at(3));
        assert_eq!(
            owner.directory(snapshot(2, vec![valid()]), at(4)),
            Err(Error::Directory)
        );
        owner.directory(snapshot(5, vec![valid()]), at(5)).unwrap();
        let mut batch = sample(6);
        for proof in &mut batch.bindings[0].observations {
            proof.observed_ms = at(6).utc_ms;
        }
        batch.bindings[0].observations[old].observed_ms = at(2).utc_ms;
        owner.collect(batch.clone(), at(6)).unwrap();
        let denied = owner.prepare(at(6)).unwrap();
        assert!(denied.desired.is_empty());
        owner.finish(denied, at(6), None).unwrap();
        batch.bindings[0].observations[old].observed_ms = at(7).utc_ms;
        batch.bindings[0].generation += 1;
        batch.facts_sequence += 1;
        batch.anchor = at(7);
        owner.collect(batch, at(7)).unwrap();
        assert_eq!(owner.prepare(at(7)).unwrap().surviving().count(), 1);
    }
}

#[test]
fn t05_one_unstageable_cutoff_cannot_cancel_an_independent_grant() {
    let mut state = engine(12);
    let mut short = rule("short", json!({"network":"home"}));
    short["expires_at"] = json!("1970-01-01T00:01:41Z");
    let other = group("b", vec![short]);
    let plan = prepared(&mut state, 749, vec![valid(), other]);
    assert_eq!(plan.desired.len(), 2);
    state.finish(plan, at(749), None).unwrap();

    // The earlier rule now has 100 ms after clock and timer uncertainty.
    // It cannot fit the two 50 ms staging margins. Its sibling still can.
    for tick in [750, 751, 850, 1_000] {
        let plan = state.prepare(at(tick)).unwrap();
        assert_eq!(plan.report.expired_rules, 1);
        assert_eq!(plan.desired.len(), 1);
        assert_eq!(plan.desired[0].provenance.group_id, "a");
        state.finish(plan, at(tick), None).unwrap();
    }
}

#[test]
fn t05_short_address_lease_preserves_a_different_address() {
    let mut state = engine(12);
    state.directory(snapshot(1, vec![valid()]), at(1)).unwrap();
    let mut batch = sample(1);
    let mut second = batch.bindings[0].clone();
    second.endpoint.address = "10.20.0.44".parse().unwrap();
    second.observations[2].valid_until_ms = Some(at(1_000).utc_ms);
    batch.bindings.push(second);
    state.collect(batch, at(1)).unwrap();
    assert_eq!(state.prepare(at(749)).unwrap().desired.len(), 2);

    let plan = state.prepare(at(750)).unwrap();
    assert_eq!(plan.report.stale_bindings, 1);
    assert_eq!(plan.desired.len(), 1);
    assert_eq!(plan.desired[0].device, device());
}

#[test]
fn t05_only_identical_contributors_with_no_earlier_cutoff_can_wait() {
    let mut owner = engine(12);
    let mut next = prepared(&mut owner, 1, vec![valid()]);
    assert_eq!(next.desired.len(), 1);
    let profile = Timing::default().validate(60_000).unwrap();
    let now = at(100);
    next.desired[0].deadline = profile.guard(now);
    let prior = next.desired.clone();
    assert!(next.can_defer_extension(&prior));
    next.desired[0].deadline = profile.guard(at(200));
    assert!(next.can_defer_extension(&prior));
    for earlier in [
        Clock {
            utc_ms: now.utc_ms - 1,
            boot_ms: now.boot_ms + 1,
        },
        Clock {
            boot_ms: now.boot_ms - 1,
            ..now
        },
        at(99),
    ] {
        next.desired[0].deadline = profile.guard(earlier);
        assert!(!next.can_defer_extension(&prior));
    }

    next.desired = prior.clone();
    assert!(!next.can_defer_extension(&[]));
    next.replacements.insert("previous episode".into());
    assert!(!next.can_defer_extension(&prior));
    next.replacements.clear();
    next.desired[0].provenance.group_id = "another group".into();
    assert!(!next.can_defer_extension(&prior));
    next.desired = prior.clone();
    next.desired[0].device.address = "10.20.0.43".parse().unwrap();
    assert!(!next.can_defer_extension(&prior));
    next.desired = prior.clone();
    let other = group("a", vec![rule("443", json!({"network":"devices"}))]);
    let changed = prepared(&mut engine(12), 2, vec![other]);
    next.desired[0].rule = changed.desired[0].rule.clone();
    assert!(!next.can_defer_extension(&prior));
    next.desired.clear();
    assert!(!next.can_defer_extension(&prior));
}
