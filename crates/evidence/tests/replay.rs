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
