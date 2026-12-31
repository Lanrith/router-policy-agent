//! Invoked only by the isolated network harness after it has provisioned
//! the owner program and two synthetic interfaces in a disposable namespace.
use evidence::binding::{Network, Topology};
use linux::{
    clock,
    nft::{
        install::Backend,
        plane::{Class, DYNAMIC, Link, Route, Routes},
        seal::{Seal, fingerprint},
    },
    writer::{Grant, Outcome, Publish},
};
use policy::{
    Direction, Peer, Service,
    decision::{Attachment, Endpoint, Location},
    schema::Interval,
    timing::Timing,
};
use reconcile::{config::Installation, engine::Revision};
use std::collections::{BTreeMap, BTreeSet};

fn link(name: &str) -> Attachment {
    Attachment {
        network: name.into(),
        interface: name.into(),
        parent: name.into(),
        routing_domain: 0,
        incarnation: 1,
        vlan: 0,
    }
}

fn grant() -> Grant {
    let now = clock::sample();
    Grant {
        endpoint: Endpoint {
            address: "192.0.2.2".parse().unwrap(),
            location: Location::Network {
                link: link("lan0"),
                prefix: "192.0.2.0/24".parse().unwrap(),
                mac: "02:00:00:00:00:02".into(),
            },
        },
        episode: "e".repeat(64),
        direction: Direction::FromDevice,
        peer: Peer::Network("lan1".into()),
        service: Service::Tcp(vec![Interval {
            from: 4000.try_into().unwrap(),
            to: 4010.try_into().unwrap(),
        }]),
        expires_ms: now.utc_ms + 60_000,
        expires_boot_ms: now.boot_ms + 60_000,
    }
}

fn fixture() -> (Installation, Routes, Publish) {
    let now = clock::sample();
    let mut networks = Vec::new();
    let mut routes = Vec::new();
    let mut interfaces = BTreeMap::new();
    for (name, index, prefix) in [("lan0", 2, "192.0.2.0/24"), ("lan1", 3, "198.51.100.0/24")] {
        networks.push(Network {
            link: link(name),
            subnet_id: None,
            prefixes: vec![prefix.parse().unwrap()],
        });
        routes.push(Route {
            interface: name.into(),
            prefix: prefix.parse().unwrap(),
            class: Class::Network(name.into()),
        });
        interfaces.insert(
            name.into(),
            Link {
                index,
                incarnation: 1,
            },
        );
    }
    let site = Installation {
        owner_revision: "c".repeat(64),
        issuer: "lab".into(),
        directory_authority: "d".repeat(64),
        nas_interval_ms: 60000,
        topology: Topology {
            schema: 1,
            generation: 1,
            networks,
            ports: vec![],
        },
        timing: Timing::default(),
        capacity: 1024,
        migration: None,
    };
    let routes = Routes {
        delegations: vec![],
        mappings: Vec::new(),
        schema: 1,
        topology_generation: 1,
        generation: 1,
        sampled: now,
        interfaces,
        routes,
        wan_online: false,
        unsupported_paths: 0,
    };
    let request = Publish {
        schema: 1,
        owner_revision: site.owner_revision.clone(),
        revision: Revision {
            writer_epoch: 1,
            generation: 1,
            topology_generation: 1,
        },
        anchor: now,
        directory_receipt: "d".repeat(64),
        position: evidence::radius::Position {
            epoch: "test-epoch".into(),
            cursor: 1,
        },
        grants: vec![grant()],
    };
    (site, routes, request)
}

#[test]
#[ignore = "requires the owner program in a disposable network namespace"]
fn isolated_publication() {
    assert_eq!(std::env::var("RPA_DISPOSABLE_NET").as_deref(), Ok("1"));
    let names: BTreeSet<_> = std::fs::read_dir("/sys/class/net")
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["lo".into(), "lan0".into(), "lan1".into()])
    );
    let (site, mut routes, mut request) = fixture();
    let profile = site.timing.validate(60000).unwrap();
    let seal = Seal {
        schema: 1,
        owner_revision: site.owner_revision.clone(),
        topology_generation: 1,
        kernel_sha256: fingerprint().unwrap().1,
        ruleset_sha256: "a".repeat(64),
        extension_sha256: "b".repeat(64),
        interfaces: BTreeSet::from(["lan0".into(), "lan1".into()]),
    };
    let mut backend = Backend::open(seal, site, profile).unwrap();
    let mut token = DYNAMIC;
    let mut issue = || {
        token += 1;
        Ok(token)
    };
    for i in 1..=5 {
        if i == 2 {
            let owned = std::process::Command::new("nft")
                .args([
                    "add",
                    "element",
                    "inet",
                    "lanrith",
                    "owner_lease",
                    "{ 192.0.2.30 timeout 20s }",
                ])
                .status()
                .unwrap();
            assert!(owned.success());
            assert_eq!(backend.inspect().unwrap().revision, Some(request.revision));
        }
        if i == 3 {
            let mut narrow = request.grants[0].clone();
            narrow.service = Service::Tcp(vec![Interval {
                from: 4004.try_into().unwrap(),
                to: 4005.try_into().unwrap(),
            }]);
            request.grants.push(narrow)
        }
        if i == 4 {
            request.grants.remove(0);
        }
        if i == 5 {
            request.grants.clear()
        }
        routes.sampled = clock::sample();
        request.anchor = routes.sampled;
        request.revision.generation = i;
        let response = backend
            .publish(
                &request,
                &routes,
                || Ok(clock::sample()),
                &mut issue,
                || Ok(()),
            )
            .unwrap();
        assert_eq!(response.outcome, Outcome::Verified);
        assert_eq!(
            response.entries,
            match i {
                3 => 3,
                5 => 0,
                _ => 1,
            }
        );
        assert_eq!(backend.inspect().unwrap().revision, Some(request.revision));
        assert!(
            backend
                .publish(
                    &request,
                    &routes,
                    || Ok(clock::sample()),
                    &mut issue,
                    || Ok(())
                )
                .is_err()
        );
    }
    assert_eq!(backend.clear().unwrap().outcome, Outcome::Empty);

    // An earlier lease runs out after the last sample but before the
    // activation syscall. The new window still has nearly a second left.
    // Carrying the old flow ID across that gap would resurrect an exchange.
    let early = clock::sample();
    let mut short = grant();
    short.expires_boot_ms = early.boot_ms + 850;
    short.expires_ms = early.utc_ms + 850;
    request.grants = vec![short];
    routes.sampled = early;
    request.anchor = early;
    request.revision.generation = 6;
    backend
        .publish(
            &request,
            &routes,
            || Ok(clock::sample()),
            &mut issue,
            || Ok(()),
        )
        .unwrap();
    request.grants = vec![grant()];
    request.anchor = clock::sample();
    routes.sampled = request.anchor;
    request.revision.generation = 7;
    let mut checks = 0;
    let result = backend.publish(
        &request,
        &routes,
        || {
            checks += 1;
            let sample = clock::sample();
            if checks == 3 {
                let delay = (early.boot_ms + 900).saturating_sub(sample.boot_ms);
                assert!(
                    delay > 100,
                    "test did not reach activation before lease expired"
                );
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            Ok(sample)
        },
        &mut issue,
        || Ok(()),
    );
    assert_eq!(checks, 3);
    assert!(result.is_err(), "late carryover reached activation");
    assert!(clock::boot_ms() - request.anchor.boot_ms < 1500);
    assert!(
        !backend
            .inspect()
            .is_ok_and(|v| v.revision == Some(request.revision))
    );
    assert_eq!(backend.clear().unwrap().outcome, Outcome::Empty);

    // A journal receipt can race a renewal before or after staging.
    // Neither may invalidate the previous verified, unextended bank.
    use linux::writer::Error;
    for number in 8..=13 {
        request.anchor = clock::sample();
        request.grants = vec![grant()];
        if number == 11 {
            // One short-lived grant will run into its staging margin
            // on the last precommit check. Preserve generation 8.
            request.grants[0].expires_boot_ms = request.anchor.boot_ms + 850;
        }
        routes.sampled = request.anchor;
        request.revision.generation = number;
        let mut calls = 0;
        let interrupted = match number {
            9 => 2,
            10 => 3,
            13 => 4,
            _ => 0,
        };
        let result = backend.publish(
            &request,
            &routes,
            || {
                calls += 1;
                if calls == 3 && number == 11 {
                    let mut late = request.anchor;
                    late.boot_ms += 750;
                    late.utc_ms += 750;
                    Ok(late)
                } else if calls == interrupted {
                    Err(Error::Superseded)
                } else {
                    Ok(clock::sample())
                }
            },
            &mut issue,
            || Ok(()),
        );
        match number {
            9..=11 => {
                assert_eq!(result.unwrap_err(), Error::Superseded);
                assert_eq!(backend.inspect().unwrap().revision.unwrap().generation, 8);
            }
            13 => {
                assert_eq!(result.unwrap_err(), Error::ActivationSuperseded);
                assert!(
                    backend.inspect().is_err(),
                    "activation changed the active bank"
                );
            }
            _ => assert_eq!(result.unwrap().revision, Some(request.revision)),
        }
    }
    assert_eq!(backend.clear().unwrap().outcome, Outcome::Empty);
}

#[test]
fn authority_rejects_overlapping_routes_and_untrusted_updates() {
    let (site, mut routes, mut request) = fixture();
    let now = clock::sample();
    let profile = site.timing.validate(60000).unwrap();
    let names = routes.interfaces.keys().cloned().collect();
    assert!(routes.validate(&site, profile, now, &names).is_ok());
    routes.routes[1].prefix = "192.0.2.128/25".parse().unwrap();
    assert_eq!(
        routes.validate(&site, profile, now, &names),
        Err(linux::writer::Error::RouteLayout)
    );
    request.grants[0].expires_boot_ms = now.boot_ms + 91_000;
    assert!(request.validate(&site, profile, None, now).is_err());
    request.grants[0].expires_boot_ms = now.boot_ms + 10_000;
    request.grants[0].peer = Peer::Network("unmapped".into());
    assert!(request.validate(&site, profile, None, now).is_err());
}

#[test]
fn t02_fuzz_expansion_is_a_disjoint_union_on_range_boundaries() {
    use linux::nft::plane::Plane;
    let (site, routes, mut update) = fixture();
    let profile = site.timing.validate(60_000).unwrap();
    let mut seed = 0x09cafe_u64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 48) as u16
    };
    for _ in 0..256 {
        let mut ports = std::collections::BTreeSet::new();
        let mut edges = BTreeSet::new();
        update.grants.clear();
        for _ in 0..1 + next() % 48 {
            let lo = 1 + next() % 256;
            let hi = lo + next() % 16;
            ports.extend(lo..=hi);
            edges.insert(lo);
            edges.insert(hi + 1);
            let mut item = grant();
            item.service = Service::Tcp(vec![Interval {
                from: lo.try_into().unwrap(),
                to: hi.try_into().unwrap(),
            }]);
            update.grants.push(item);
        }
        let mut token = DYNAMIC;
        let now = clock::sample();
        let projected = Plane::project(&update, &routes, now, profile, None, || {
            token += 1;
            Ok(token)
        })
        .unwrap();
        let expected = edges.iter().filter(|x| ports.contains(*x)).count();
        assert_eq!(projected.count(), expected);
        update.grants.reverse();
        let again = Plane::project(&update, &routes, now, profile, Some(&projected), || {
            panic!("continuous region lost")
        })
        .unwrap();
        assert_eq!(again.count(), expected);
    }
}

#[test]
fn t05_staging_delay_does_not_revoke_the_previous_generation() {
    use linux::writer::Error;
    let (site, _, mut request) = fixture();
    let now = clock::sample();
    let profile = site.timing.validate(60_000).unwrap();
    for remaining in [101, 100, 99, 0] {
        request.grants[0].expires_boot_ms = now.boot_ms + remaining;
        let result = request.validate(&site, profile, None, now);
        if remaining > 100 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(Error::Superseded));
        }
    }
    request.grants[0].peer = Peer::Network("unmapped".into());
    assert_eq!(
        request.validate(&site, profile, None, now),
        Err(Error::Authority)
    );
}

#[test]
fn t05_route_clock_and_age_fail_separately_at_the_exact_guard_boundary() {
    use linux::writer::Error;
    use policy::timing::Clock;
    let (site, routes, _) = fixture();
    let profile = site.timing.validate(60_000).unwrap();
    let names = routes.interfaces.keys().cloned().collect();
    let at = |offset| Clock {
        boot_ms: routes.sampled.boot_ms + offset,
        utc_ms: routes.sampled.utc_ms + offset,
    };
    let validate = |now| routes.validate(&site, profile, now, &names);
    assert_eq!(validate(at(site.timing.withdrawal_ms - 1)), Ok(()));
    assert_eq!(
        validate(at(site.timing.withdrawal_ms)),
        Err(Error::RouteAge)
    );
    let discontinuity = Clock {
        utc_ms: routes.sampled.utc_ms + site.timing.clock_error_ms + 1,
        ..routes.sampled
    };
    assert_eq!(validate(discontinuity), Err(Error::RouteClock));
}

#[test]
fn t05_route_confirmation_preserves_the_original_guard_and_checks_all_fields() {
    use linux::writer::Error;
    use policy::timing::Clock;

    let (site, routes, _) = fixture();
    let profile = site.timing.validate(60_000).unwrap();
    let at = |offset| Clock {
        boot_ms: routes.sampled.boot_ms + offset,
        utc_ms: routes.sampled.utc_ms + offset,
    };
    let refreshed = Routes {
        sampled: at(100),
        ..routes.clone()
    };
    assert_eq!(routes.confirm(refreshed.clone(), at(110), profile), Ok(()));
    assert_eq!(
        routes.confirm(refreshed.clone(), at(site.timing.withdrawal_ms), profile),
        Err(Error::RouteAge)
    );
    assert_eq!(
        routes.confirm(refreshed.clone(), at(99), profile),
        Err(Error::RouteClock)
    );
    assert_eq!(
        refreshed.confirm(routes.clone(), at(120), profile),
        Err(Error::RouteClock)
    );

    for changed in [
        Routes {
            schema: 2,
            ..refreshed.clone()
        },
        Routes {
            unsupported_paths: refreshed.unsupported_paths + 1,
            ..refreshed.clone()
        },
        Routes {
            topology_generation: refreshed.topology_generation + 1,
            ..refreshed.clone()
        },
        Routes {
            generation: refreshed.generation + 1,
            ..refreshed.clone()
        },
        Routes {
            wan_online: !refreshed.wan_online,
            ..refreshed.clone()
        },
        Routes {
            routes: vec![],
            ..refreshed.clone()
        },
        Routes {
            interfaces: Default::default(),
            ..refreshed
        },
    ] {
        assert_eq!(
            routes.confirm(changed, at(110), profile),
            Err(Error::Generation)
        );
    }
}
