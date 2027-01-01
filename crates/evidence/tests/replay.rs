use evidence::{binding::*, radius::*};
use policy::{
    decision::Attachment,
    timing::{Clock, Observation, Timing},
};
use std::collections::BTreeSet;

const MAC: &str = "02:00:00:00:00:82";

fn now(seconds: u64) -> Clock {
    Clock {
        utc_ms: seconds * 1000,
        boot_ms: seconds * 1000,
    }
}

fn replay(barrier: u64) -> Replay {
    Replay::new(
        "journal-19".into(),
        BTreeSet::from(["west".into(), "east".into()]),
        barrier * 1000,
    )
    .unwrap()
}
fn frame(cursor: u64, receipt: u64, event: Event) -> Frame {
    Frame {
        schema: 1,
        cursor,
        received_ms: receipt * 1000,
        nas_id: "west".into(),
        event,
    }
}
fn login(id: &str, source: Source) -> Admission {
    Admission {
        id: id.into(),
        mac: MAC.parse().unwrap(),
        device_key: "camera".into(),
        attachment: "radio".into(),
        placement: Placement::Fixed,
        expected_network: Some("devices".into()),
        sent_vlan: None,
        supplied_vlan: (source == Source::Upstream).then_some(20),
        upstream: match source {
            Source::Upstream => Upstream::Accept,
            Source::LocalDefault => Upstream::Reject,
            Source::OutageCache => Upstream::Timeout,
        },
        reject_action: RejectAction::AcceptLocal,
        accepted: true,
        source: Some(source),
        session_limit_s: Some(300),
    }
}
fn report(id: &str, event_s: u64, session_s: u64) -> Report {
    Report {
        admission_id: id.into(),
        session_id: "reused".into(),
        attachment: "radio".into(),
        mac: MAC.parse().unwrap(),
        vlan: None,
        addresses: ["fd20::a", "fd20::b"].map(|s| s.parse().unwrap()).to_vec(),
        event_s,
        delay_s: 0,
        session_s,
    }
}
fn admitted(stream: &mut Replay, cursor: u64, id: &str, start: u64) {
    stream
        .apply(
            &frame(cursor, start, Event::Admission(login(id, Source::Upstream))),
            now(start),
        )
        .unwrap();
    stream
        .apply(
            &frame(cursor + 1, start, Event::Start(report(id, start, 0))),
            now(start),
        )
        .unwrap();
}
fn stop(id: &str) -> Event {
    Event::Stop {
        admission_id: id.into(),
        session_id: "reused".into(),
    }
}

#[test]
fn t04_no_grant_from_acceptance_or_unknown_interim() {
    let mut stream = replay(0);
    let login = frame(1, 100, Event::Admission(login("a", Source::Upstream)));
    stream.apply(&login, now(100)).unwrap();
    assert_eq!(stream.sessions().count(), 0);
    let interim = frame(2, 101, Event::Interim(report("a", 101, 1)));
    assert_eq!(stream.apply(&interim, now(101)), Ok(Outcome::Uncorrelated));
    assert_eq!(stream.sessions().count(), 0);
    assert_eq!(stream.apply(&interim, now(112)), Ok(Outcome::Duplicate));
    let mut forged = frame(3, 102, stop("a"));
    forged.nas_id = "untrusted".into();
    assert_eq!(stream.apply(&forged, now(103)), Err(Error::Untrusted));
    assert_eq!(stream.checkpoint().unwrap().cursor, 2);
}

#[test]
fn t04_t05_replay_does_not_renew_and_restart_waits_for_confirmation() {
    let mut stream = replay(110);
    admitted(&mut stream, 1, "a", 100);
    assert_eq!(stream.sessions().count(), 0);
    let good = frame(3, 160, Event::Interim(report("a", 161, 60)));
    stream.apply(&good, now(165)).unwrap();
    assert_eq!(
        stream.sessions().next().unwrap().observed.observed_ms,
        160_000
    );
    for (cursor, event, duration) in [(4, 165, 60), (5, 160, 59)] {
        let duplicate = frame(cursor, 165, Event::Interim(report("a", event, duration)));
        assert_eq!(stream.apply(&duplicate, now(170)), Ok(Outcome::Duplicate));
    }
    assert_eq!(
        stream.sessions().next().unwrap().observed.observed_ms,
        160_000
    );
    let skew = frame(6, 180, Event::Interim(report("a", 182, 80)));
    assert_eq!(stream.apply(&skew, now(180)), Ok(Outcome::Skew));
    assert_eq!(stream.sessions().count(), 0);
    let mut other = login("b", Source::Upstream);
    other.mac = "02:00:00:00:00:aa".parse().unwrap();
    other.device_key = "spare".into();
    let mut start = report("b", 181, 0);
    start.mac = other.mac;
    stream
        .apply(&frame(7, 181, Event::Admission(other)), now(181))
        .unwrap();
    stream
        .apply(&frame(8, 181, Event::Start(start)), now(181))
        .unwrap();
    assert_eq!(stream.sessions().next().unwrap().admission.id, "b");
    assert_eq!(stream.checkpoint().unwrap().cursor, 8);
    assert_eq!(stream.skew_count, 1);
}

#[test]
fn t04_t08_stop_retires_only_original_incarnation_and_nas_reset_is_authoritative() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let old = stream.sessions().next().unwrap().nas_epoch.clone();
    stream.apply(&frame(3, 300, stop("a")), now(110)).unwrap();
    assert_eq!(stream.sessions().count(), 0);
    admitted(&mut stream, 4, "a", 111);
    assert_eq!(stream.sessions().count(), 0);
    admitted(&mut stream, 6, "b", 112);
    stream.apply(&frame(8, 115, stop("a")), now(115)).unwrap();
    assert_eq!(stream.sessions().next().unwrap().admission.id, "b");
    stream
        .apply(&frame(9, 116, Event::NasOff), now(116))
        .unwrap();
    stream
        .apply(&frame(10, 117, Event::NasOn), now(117))
        .unwrap();
    assert_eq!(stream.sessions().count(), 0);
    admitted(&mut stream, 11, "c", 118);
    let current = stream.sessions().next().unwrap();
    assert_ne!(current.nas_epoch, old);
    assert!(stream.checkpoint().unwrap().retired.contains("a"));
    assert!(stream.checkpoint().unwrap().retired.contains("b"));
}

#[test]
fn t04_t12_failed_login_does_not_retire_but_local_or_cache_replacement_does() {
    for source in [Source::LocalDefault, Source::OutageCache] {
        let mut stream = replay(0);
        admitted(&mut stream, 1, "a", 100);
        let refusal = Admission {
            accepted: false,
            source: None,
            ..login("failed", Source::LocalDefault)
        };
        stream
            .apply(&frame(3, 101, Event::Admission(refusal)), now(101))
            .unwrap();
        assert_eq!(stream.sessions().count(), 1);
        stream
            .apply(
                &frame(4, 102, Event::Admission(login("b", source))),
                now(102),
            )
            .unwrap();
        stream
            .apply(&frame(5, 102, Event::Start(report("b", 102, 0))), now(102))
            .unwrap();
        assert_eq!(stream.sessions().count(), 0);
        assert_eq!(stream.all_sessions().count(), 1);
        assert!(stream.checkpoint().unwrap().retired.contains("a"));
    }
}

#[test]
fn t04_gap_or_changed_cursor_fences_scope() {
    for cursor in [1, 4] {
        let mut stream = replay(0);
        admitted(&mut stream, 1, "a", 100);
        assert!(
            stream
                .apply(&frame(cursor, 101, stop("unknown")), now(101))
                .is_err()
        );
        assert_eq!(stream.sessions().count(), 0);
        assert!(stream.checkpoint().is_err());
        assert!(
            stream
                .apply(&frame(3, 102, Event::NasOn), now(102))
                .is_err()
        );
    }
}

fn topology() -> Topology {
    let link = Attachment {
        network: "devices".into(),
        interface: "lan.20".into(),
        parent: "lan".into(),
        routing_domain: 9,
        incarnation: 42,
        vlan: 20,
    };
    Topology {
        schema: 1,
        generation: 4,
        networks: vec![Network {
            link,
            subnet_id: None,
            prefixes: ["10.20.0.0/16", "fd20::/64"]
                .map(|s| s.parse().unwrap())
                .to_vec(),
        }],
        ports: vec![Port {
            nas_id: "west".into(),
            attachment: "radio".into(),
            networks: BTreeSet::from(["devices".into()]),
        }],
    }
}

fn facts(topology: &Topology) -> Facts {
    let link = topology.networks[0].link.clone();
    let observed = Observation {
        observed_ms: 101_000,
        valid_until_ms: Some(150_000),
    };
    let checked = PlacementProof {
        admission_id: "a".into(),
        nas_id: "west".into(),
        session_id: "reused".into(),
        attachment: "radio".into(),
        mac: MAC.parse().unwrap(),
        link: link.clone(),
        observed,
        ingress_verified: true,
        delivery_verified: true,
    };
    let ownership = ["10.20.0.82", "fd20::a", "fd20::b"]
        .into_iter()
        .enumerate()
        .map(|(i, ip)| Ownership {
            admission_id: "a".into(),
            address: ip.parse().unwrap(),
            link: link.clone(),
            mac: checked.mac,
            generation: 1,
            kind: if i == 0 {
                ProofKind::Dhcp
            } else {
                ProofKind::AuthenticatedIpv6
            },
            state: State::Current,
            observed,
            link_observed: (i != 0).then_some(observed),
        })
        .collect();
    Facts {
        schema: 1,
        topology_generation: topology.generation,
        sequence: 1,
        before: vec![checked.clone()],
        after: vec![checked],
        ownership,
    }
}

fn verified(input: &Facts, stream: &Replay) -> Verification {
    verify(
        &topology().index().unwrap(),
        input,
        stream,
        now(105),
        Timing::default().validate(60_000).unwrap(),
    )
    .unwrap()
}

#[test]
fn t04_exact_ipv6_and_independent_ownership() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let mut input = facts(&topology());
    assert_eq!(verified(&input, &stream).bindings.len(), 3);
    input.ownership[1].link_observed = None;
    assert_eq!(verified(&input, &stream).bindings.len(), 2);
    input.ownership[2].address = "fd20::c".parse().unwrap();
    let result = verified(&input, &stream);
    assert_eq!(result.bindings.len(), 1);
    assert!(result.bindings[0].endpoint.address.is_ipv4());
    assert_eq!(result.issues[&Issue::Ipv6Evidence], 2);
    input.ownership[0].observed.valid_until_ms = Some(105_000);
    assert!(verified(&input, &stream).bindings.is_empty());
}

#[test]
fn t04_disputes_recreation_and_roaming_do_not_choose_latest() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let mut input = facts(&topology());
    let mut other = input.ownership[0].clone();
    other.admission_id = "b".into();
    input.ownership.push(other);
    assert_eq!(verified(&input, &stream).bindings.len(), 2);
    input.after[0].link.incarnation += 1;
    assert!(verified(&input, &stream).bindings.is_empty());
    input = facts(&topology());
    input.after[0].link.parent = "different".into();
    assert!(verified(&input, &stream).bindings.is_empty());
    input = facts(&topology());
    for mut event in [
        frame(3, 102, Event::Admission(login("b", Source::Upstream))),
        frame(4, 102, Event::Start(report("b", 102, 0))),
    ] {
        event.nas_id = "east".into();
        stream.apply(&event, now(104)).unwrap();
    }
    let result = verified(&input, &stream);
    assert!(result.bindings.is_empty());
    assert_eq!(result.issues[&Issue::DuplicateSession], 2);
}

#[test]
fn t12_ignored_vlan_never_imposes_placement_and_sent_vlan_always_does() {
    let mut stream = replay(0);
    let ignored = Admission {
        expected_network: None,
        supplied_vlan: Some(10),
        ..login("a", Source::Upstream)
    };
    stream
        .apply(&frame(1, 100, Event::Admission(ignored)), now(100))
        .unwrap();
    stream
        .apply(&frame(2, 100, Event::Start(report("a", 100, 0))), now(100))
        .unwrap();
    assert_eq!(verified(&facts(&topology()), &stream).bindings.len(), 3);
    let mut stream = replay(0);
    let assigned = Admission {
        placement: Placement::Dynamic,
        expected_network: None,
        supplied_vlan: Some(10),
        sent_vlan: Some(10),
        ..login("a", Source::Upstream)
    };
    stream
        .apply(&frame(1, 100, Event::Admission(assigned)), now(100))
        .unwrap();
    stream
        .apply(&frame(2, 100, Event::Start(report("a", 100, 0))), now(100))
        .unwrap();
    assert!(verified(&facts(&topology()), &stream).bindings.is_empty());
}

fn live(time: u64) -> sample::Sample {
    let links = sample::Links {
        sampled: now(time),
        verified: BTreeSet::from(["devices".into()]),
        assignments: vec![],
    };
    let mut addresses = Vec::new();
    for (address, kind) in [
        ("10.20.0.2", ProofKind::Dhcp),
        ("fd20::a", ProofKind::AuthenticatedIpv6),
        ("fd20::e", ProofKind::AuthenticatedIpv6),
    ] {
        addresses.push(sample::Address {
            network: "devices".into(),
            address: address.parse().unwrap(),
            mac: MAC.parse().unwrap(),
            kind,
            observed: Observation {
                observed_ms: 101_000,
                valid_until_ms: Some(132_000),
            },
            state: State::Current,
            generation: 1,
        });
    }
    sample::Sample {
        delegations: vec![],
        schema: 2,
        topology_generation: 4,
        before: links.clone(),
        after: links,
        addresses,
    }
}

#[test]
fn t04_live_exact_session_requires_attachment_when_accounting_omits_vlan() {
    let site = topology();
    let site = site.index().unwrap();
    let profile = Timing::default().validate(60_000).unwrap();
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let mut episodes = sample::Episodes::default();
    let mut input = live(102);
    let mut project = |item: sample::Sample| {
        let facts = episodes
            .correlate(&site, item, &stream, now(102), profile)
            .unwrap();
        verify(&site, &facts, &stream, now(102), profile)
            .unwrap()
            .bindings
    };
    assert!(project(input.clone()).is_empty());
    let attestation = sample::Assignment {
        nas_id: "west".into(),
        admission_id: "a".into(),
        session_id: "reused".into(),
        attachment: "radio".into(),
        network: "devices".into(),
        mac: MAC.parse().unwrap(),
        observed: Observation {
            observed_ms: 101_000,
            valid_until_ms: Some(130_000),
        },
    };
    input.before.assignments.push(attestation.clone());
    assert!(project(input.clone()).is_empty());
    input.after.assignments.push(attestation.clone());
    let records = project(input.clone());
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|b| b.endpoint.address.to_string() != "fd20::e")
    );
    input.after.assignments[0].session_id = "other".into();
    assert!(project(input.clone()).is_empty());
    input.after.assignments[0] = attestation.clone();
    input.after.assignments.push(attestation);
    assert!(project(input).is_empty());
}

#[test]
fn t04_live_reassignment_aging_and_frozen_sampler() {
    let site = topology();
    let site = site.index().unwrap();
    let profile = Timing::default().validate(60_000).unwrap();
    let mut stream = replay(0);
    stream
        .apply(
            &frame(1, 100, Event::Admission(login("a", Source::Upstream))),
            now(100),
        )
        .unwrap();
    let mut start = report("a", 100, 0);
    start.vlan = Some(20);
    stream
        .apply(&frame(2, 100, Event::Start(start)), now(100))
        .unwrap();
    let mut episodes = sample::Episodes::default();
    let mut project = |item: sample::Sample| {
        let clock = item.after.sampled;
        let facts = episodes
            .correlate(&site, item, &stream, clock, profile)
            .unwrap();
        verify(&site, &facts, &stream, clock, profile)
            .unwrap()
            .bindings
    };
    let first = project(live(102));
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].generation, project(live(103))[0].generation);
    let mut next = live(104);
    let mut conflict = next.addresses[0].clone();
    conflict.mac = "02:00:00:00:00:aa".parse().unwrap();
    next.addresses.push(conflict);
    let current = project(next);
    assert_eq!(current.len(), 1);
    assert!(current[0].endpoint.address.is_ipv6());
    let reacquired = project(live(105));
    assert_ne!(first[0].generation, reacquired[0].generation);
    assert_eq!(first[1].generation, reacquired[1].generation);
    let mut missing = live(106);
    missing.after.verified.clear();
    assert!(project(missing).is_empty());
    assert_eq!(
        episodes
            .correlate(&site, live(108), &stream, now(110), profile)
            .unwrap_err(),
        Issue::Stale
    );
}

#[test]
fn t04_continuous_accounting_outlives_duplicate_window() {
    let mut stream = replay(0);
    let mut auth = login("long", Source::Upstream);
    auth.session_limit_s = None;
    stream
        .apply(&frame(1, 10, Event::Admission(auth)), now(10))
        .unwrap();
    stream
        .apply(&frame(2, 10, Event::Start(report("long", 10, 0))), now(10))
        .unwrap();
    for i in 1..=65_537 {
        let at = 10 + 60 * i;
        let update = frame(2 + i, at, Event::Interim(report("long", at, 60 * i)));
        assert_eq!(stream.apply(&update, now(at)).unwrap(), Outcome::Observed);
    }
    assert_eq!(stream.checkpoint().unwrap().cursor, 65_539);
    assert_eq!(stream.sessions().next().unwrap().duration_s, 65_537 * 60);
}

#[test]
fn t05_only_unchanged_interims_can_cross_the_commit_boundary() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let initial = Position::from(stream.checkpoint().unwrap());
    let other = Position {
        epoch: "another".into(),
        cursor: initial.cursor,
    };
    assert!(!stream.unchanged_since(&other));
    for (cursor, at) in [(3, 120), (4, 130)] {
        let update = frame(cursor, at, Event::Interim(report("a", at, at - 100)));
        stream.apply(&update, now(at)).unwrap();
        assert!(stream.unchanged_since(&initial));
    }
    let mut changed = report("a", 140, 40);
    changed.addresses.pop();
    stream
        .apply(&frame(5, 140, Event::Interim(changed)), now(140))
        .unwrap();
    assert!(!stream.unchanged_since(&initial));
    stream
        .apply(
            &frame(6, 150, Event::Interim(report("a", 150, 50))),
            now(150),
        )
        .unwrap();
    assert!(!stream.unchanged_since(&initial)); // ABA
    let after = Position::from(stream.checkpoint().unwrap());
    stream.apply(&frame(7, 151, stop("a")), now(151)).unwrap();
    assert!(!stream.unchanged_since(&after));
    assert!(!stream.unchanged_since(&Position {
        cursor: 100,
        ..initial
    }));
}

#[test]
fn t04_intervening_ipv6_loss_does_not_retire_ipv4_or_preserve_reacquired_flows() {
    let site = topology();
    let site = site.index().unwrap();
    let profile = Timing::default().validate(60_000).unwrap();
    let mut stream = replay(0);
    stream
        .apply(
            &frame(1, 100, Event::Admission(login("a", Source::Upstream))),
            now(100),
        )
        .unwrap();
    let mut episodes = sample::Episodes::default();
    let mut project = |stream: &Replay, t| {
        let facts = episodes
            .correlate(&site, live(t), stream, now(t), profile)
            .unwrap();
        verify(&site, &facts, stream, now(t), profile)
            .unwrap()
            .bindings
            .into_iter()
            .map(|b| (b.endpoint.address.is_ipv6(), b.generation))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    for cursor in 2..=5 {
        let t = 98 + cursor;
        let mut value = report("a", t, t - 100);
        value.vlan = Some(20);
        if cursor == 4 {
            value.addresses.clear();
        }
        let event = if cursor == 2 {
            Event::Start(value)
        } else {
            Event::Interim(value)
        };
        stream.apply(&frame(cursor, t, event), now(t)).unwrap();
        if cursor == 2 {
            assert_eq!(project(&stream, 101).len(), 2);
        }
    }
    let current = project(&stream, 104);
    assert_eq!(current[&false], 101_000);
    assert_eq!(current[&true], 104_000);
}

#[test]
fn t10_refused_admissions_are_visible_and_bounded_without_moving_authority() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "accepted", 100);
    for cursor in 3..=263 {
        let denied = Admission {
            accepted: false,
            source: None,
            upstream: Upstream::Reject,
            reject_action: RejectAction::Reject,
            ..login(&format!("refusal-{cursor}"), Source::LocalDefault)
        };
        assert_eq!(
            stream.apply(&frame(cursor, 101, Event::Admission(denied)), now(101)),
            Ok(Outcome::Refused)
        );
    }
    let checkpoint = stream.checkpoint().unwrap().clone();
    let recent = stream.recent();
    assert_eq!(recent.entries.len(), MAX_RECENT);
    assert_eq!(recent.omitted, 6);
    assert_eq!(recent.entries[0].number, 263);
    assert!(recent.entries.iter().all(|e| !e.admission.accepted));
    assert!(recent.valid(263));
    assert!(!recent.valid(262));
    assert_eq!(stream.checkpoint().unwrap(), &checkpoint);
    assert_eq!(stream.sessions().count(), 1);
}

#[test]
fn t04_t07_delegated_subnet_requires_both_the_configured_id_and_an_exact_host() {
    let mut config = topology();
    let mut lease = Delegation {
        network: config.networks[0].link.network.clone(),
        pool: "2001:db8:75::/56".parse().unwrap(),
    };
    assert!(config.resolve(&[lease.clone()]).is_err());
    config.networks[0].subnet_id = Some(22);
    let projected = config.resolve(&[lease.clone()]).unwrap();
    let prefixes = &projected.networks[0].prefixes;
    assert!(prefixes.contains(&"2001:db8:75:16::/64".parse().unwrap()));
    assert!(!prefixes.contains(&"2001:db8:75:17::/64".parse().unwrap()));
    let mut stream = replay(0);
    admitted(&mut stream, 1, "admission", 100);
    let mut facts = live(101);
    let profile = Timing::default().validate(60_000).unwrap();
    facts.addresses.clear();
    let index = projected.index().unwrap();
    let sample = sample::Episodes::default()
        .correlate(&index, facts, &stream, now(102), profile)
        .unwrap();
    let observed = verify(&index, &sample, &stream, now(102), profile).unwrap();
    assert!(observed.bindings.is_empty());
    for invalid in [
        "fd00::/56",
        "2001:db8:75::/61",
        "2001:db8:75::/65",
        "2001:db8:75::11/56",
    ] {
        lease.pool = invalid.parse().unwrap();
        assert!(config.resolve(&[lease.clone()]).is_err());
    }
}

#[test]
fn t04_local_retirement_stays_bounded_beyond_the_dedup_window() {
    let mut stream = replay(0);
    let id = |cursor| format!("{cursor:016x}{:032x}", 42);
    let count = MAX_EVENTS as u64 + 100;
    for cursor in 1..=count {
        let admission = login(&id(cursor), Source::Upstream);
        stream
            .apply(&frame(cursor, 1, Event::Admission(admission)), now(1))
            .unwrap();
    }
    let current = stream.checkpoint().unwrap();
    assert!(current.retired.valid(current.cursor));
    assert!(current.retired.contains(&id(1)));
    assert!(current.retired.contains(&id(count - 1)));
    assert!(!current.retired.contains(&id(count)));
    assert!(serde_json::to_vec(&current).unwrap().len() < 256);
    let old = frame(count + 1, 1, Event::Start(report(&id(1), 1, 0)));
    assert_eq!(stream.apply(&old, now(1)), Ok(Outcome::Uncorrelated));
    let replayed = frame(
        count + 2,
        1,
        Event::Admission(login(&id(1), Source::Upstream)),
    );
    assert_eq!(stream.apply(&replayed, now(1)), Err(Error::Malformed));
    assert!(stream.checkpoint().is_err());
}

fn unique_login(cursor: u64) -> Admission {
    let mut entry = login(&format!("{cursor:016x}{cursor:032x}"), Source::Upstream);
    entry.mac = format!("02:01:00:00:{:02x}:{:02x}", cursor / 256, cursor % 256)
        .parse()
        .unwrap();
    entry.device_key = format!("other-{cursor}");
    entry
}

fn start_unique(stream: &mut Replay, cursor: u64, at: u64) {
    let entry = unique_login(cursor);
    let mut start = report(&entry.id, at, 0);
    start.mac = entry.mac;
    stream
        .apply(&frame(cursor, at, Event::Admission(entry)), now(at))
        .unwrap();
    assert_eq!(
        stream.apply(&frame(cursor + 1, at, Event::Start(start)), now(at)),
        Ok(Outcome::Observed)
    );
}

#[test]
fn t11_overflow_retains_negative_evidence_and_never_blocks_a_following_stop() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    for i in 1..MAX_SESSIONS as u64 {
        start_unique(&mut stream, i * 2 + 1, 100);
    }
    let input = facts(&topology());
    assert_eq!(stream.sessions().count(), MAX_SESSIONS);
    assert_eq!(verified(&input, &stream).bindings.len(), 3);
    let next = 2 * MAX_SESSIONS as u64 + 1;
    let duplicate = format!("{next:016x}{next:032x}");
    // The 4097th session cannot grant, but its authenticated MAC claim
    // still prevents the previously observed owner from qualifying.
    for mut e in [
        frame(
            next,
            102,
            Event::Admission(login(&duplicate, Source::Upstream)),
        ),
        frame(next + 1, 102, Event::Start(report(&duplicate, 102, 0))),
    ] {
        e.nas_id = "east".into();
        stream.apply(&e, now(102)).unwrap();
    }
    assert_eq!(stream.excess_sessions(), 1);
    assert!(stream.recent().entries[0].issues.contains(&Issue::Capacity));
    assert!(verified(&input, &stream).bindings.is_empty());
    assert_eq!(stream.sessions().count(), MAX_SESSIONS);
    let previous = stream.checkpoint().unwrap().clone();
    let stopped = unique_login(3);
    assert_eq!(
        stream.apply(&frame(next + 2, 103, stop(&stopped.id)), now(103)),
        Ok(Outcome::Withdrawn)
    );
    assert_eq!(stream.sessions().count(), MAX_SESSIONS - 1);
    assert!(!stream.sessions().any(|s| s.admission.id == duplicate));
    let mut done = frame(next + 3, 104, stop(&duplicate));
    done.nas_id = "east".into();
    assert_eq!(stream.apply(&done, now(104)), Ok(Outcome::Withdrawn));
    assert_eq!(stream.excess_sessions(), 0);
    assert_eq!(verified(&input, &stream).bindings.len(), 3);
    start_unique(&mut stream, next + 4, 105);
    assert_eq!(stream.sessions().count(), MAX_SESSIONS);
    let check = stream.checkpoint().unwrap();
    assert!(check.retired.contains(&duplicate) && check.retired.contains(&stopped.id));
    assert!(previous.retired.is_subset(&check.retired));
    assert!(check.retired.valid(check.cursor));
}

#[test]
fn t11_unstarted_receipts_expire_under_pressure_without_dropping_live_sessions() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let max = MAX_SESSIONS as u64;
    for cursor in 3..=max + 2 {
        let entry = unique_login(cursor);
        stream
            .apply(&frame(cursor, 100, Event::Admission(entry)), now(100))
            .unwrap();
    }
    let current = frame(max + 3, 160, Event::Interim(report("a", 160, 60)));
    assert_eq!(stream.apply(&current, now(160)), Ok(Outcome::Observed));
    start_unique(&mut stream, max + 4, 190);
    let check = stream.checkpoint().unwrap();
    assert!(check.retired.contains(&unique_login(max + 2).id));
    assert!(!check.retired.contains("a"));
    assert_eq!(stream.sessions().count(), 2);
    assert_eq!(stream.resync_required(), 0);
}

#[test]
fn t11_exhausted_negative_reserve_requires_authenticated_resynchronization() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let last = 2 * MAX_SESSIONS as u64 + 2;
    for cursor in 3..=last {
        stream
            .apply(
                &frame(cursor, 100, Event::Admission(unique_login(cursor))),
                now(100),
            )
            .unwrap();
    }
    assert_eq!(stream.resync_required(), 1);
    assert_eq!(stream.sessions().count(), 0);
    assert_eq!(
        stream.apply(&frame(last + 1, 101, stop("a")), now(101)),
        Ok(Outcome::Uncorrelated)
    );
    assert_eq!(
        stream.apply(
            &frame(last + 2, 101, Event::Admission(unique_login(last + 2))),
            now(101)
        ),
        Ok(Outcome::Ineligible)
    );
    stream
        .apply(&frame(last + 3, 102, Event::NasOn), now(102))
        .unwrap();
    assert_eq!(stream.resync_required(), 0);
    start_unique(&mut stream, last + 4, 103);
    assert_eq!(stream.sessions().count(), 1);
    let check = stream.checkpoint().unwrap();
    assert!(check.retired.contains("a") && check.retired.contains(&unique_login(last + 2).id));
    assert!(check.retired.valid(check.cursor));
}

#[test]
fn t05_unrelated_logins_do_not_fence_live_bindings_but_replacements_and_starts_do() {
    let mut stream = replay(0);
    admitted(&mut stream, 1, "a", 100);
    let initial = Position::from(stream.checkpoint().unwrap());
    let mut refused = login("r", Source::Upstream);
    refused.upstream = Upstream::Reject;
    refused.accepted = false;
    refused.source = None;
    refused.supplied_vlan = None;
    stream
        .apply(&frame(3, 101, Event::Admission(refused)), now(101))
        .unwrap();
    assert!(stream.unchanged_since(&initial));

    let mut other = login("b", Source::LocalDefault);
    other.attachment = "other".into();
    stream
        .apply(&frame(4, 102, Event::Admission(other)), now(102))
        .unwrap();
    assert!(stream.unchanged_since(&initial));
    assert_eq!(stream.sessions().count(), 1);
    let mut start = report("b", 103, 0);
    start.attachment = "other".into();
    stream
        .apply(&frame(5, 103, Event::Start(start)), now(103))
        .unwrap();
    assert!(!stream.unchanged_since(&initial));

    let latest = Position::from(stream.checkpoint().unwrap());
    stream
        .apply(
            &frame(6, 104, Event::Admission(login("c", Source::OutageCache))),
            now(104),
        )
        .unwrap();
    assert!(!stream.unchanged_since(&latest));
    assert_eq!(stream.sessions().count(), 0);
}
