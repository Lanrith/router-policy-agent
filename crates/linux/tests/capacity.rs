//! Reproducible example profile. These are component timings, never physical
//! line-rate or endurance evidence. All maxima use the same dataset.
use evidence::{
    binding::{Binding, Network, Port, Topology},
    digest,
    directory::{
        Device, Document, Error, MAX_DEVICES, MAX_GROUPS, MAX_SNAPSHOT, Membership, Records,
        Snapshot,
    },
    radius::Checkpoint,
};
use linux::{
    clock,
    nft::plane::{Class, DYNAMIC, Link, Plane, Route, Routes},
    writer::Publish,
};
use policy::{
    decision::{Attachment, Endpoint, Location},
    strict,
    timing::{Clock, Observation, Timing},
};
use reconcile::{
    config::{Config, Installation, Mode},
    engine::{Collection, Engine},
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    time::Instant,
};

const LIMIT: usize = 16_384;
const ISSUER: &str = "fixture";

fn site() -> Installation {
    let networks = [("lan0", "10.50.0.0/16"), ("lan1", "10.52.0.0/16")]
        .map(|(name, network)| Network {
            link: Attachment {
                network: name.into(),
                interface: name.into(),
                parent: name.into(),
                routing_domain: 0,
                incarnation: 1,
                vlan: 0,
            },
            subnet_id: None,
            prefixes: vec![network.parse().unwrap()],
        })
        .to_vec();
    Installation {
        owner_revision: digest(b"owner"),
        issuer: ISSUER.into(),
        directory_authority: digest(b"directory"),
        topology: Topology {
            schema: 1,
            generation: 1,
            networks,
            ports: vec![Port {
                nas_id: "nas".into(),
                attachment: "camera".into(),
                networks: BTreeSet::from(["lan0".into()]),
            }],
        },
        nas_interval_ms: 60_000,
        capacity: LIMIT,
        timing: Timing::default(),
        migration: None,
    }
}

fn routes(site: &Installation, now: Clock) -> Routes {
    let mut routes = Routes {
        delegations: vec![],
        schema: 1,
        topology_generation: 1,
        generation: 1,
        interfaces: BTreeMap::new(),
        mappings: vec![],
        sampled: now,
        routes: vec![],
        wan_online: false,
        unsupported_paths: 0,
    };
    for (i, network) in site.topology.networks.iter().enumerate() {
        let name = network.link.interface.clone();
        routes.interfaces.insert(
            name.clone(),
            Link {
                index: 2 + i as u32,
                incarnation: 1,
            },
        );
        routes.routes.push(Route {
            class: Class::Network(name.clone()),
            interface: name,
            prefix: network.prefixes[0],
        });
    }
    routes
}

fn snapshot(records: Records, seq: u64, now: Clock) -> Result<Snapshot, Error> {
    Snapshot::complete(
        ISSUER.into(),
        now.utc_ms,
        digest(b"directory"),
        Some(seq),
        records,
    )
}

fn directory(now: Clock) -> Records {
    let devices = (0..MAX_DEVICES)
        .map(|i| Device {
            id: format!("d{i}"),
            key: format!("device-{i}"),
            mac: format!("0200{i:08x}").parse().unwrap(),
            active: true,
        })
        .collect();
    let document=json!({"schema_version":3,"rules":(["first","second"]).map(|id|json!({
        "id":id,"direction":"from_device","peer":{"network":"lan1"},"protocol":"tcp","ports":[443],"reason":"scope"
    }))}).to_string();
    let groups = (0..MAX_GROUPS)
        .map(|i| Membership {
            id: format!("g{i}"),
            members: BTreeSet::from([format!("d{}", i % MAX_DEVICES)]),
            document: Document::Policy(document.clone()),
        })
        .collect();
    let mut records = Records { devices, groups };
    let compact = snapshot(records.clone(), 1, now).unwrap();
    let spare = MAX_SNAPSHOT - serde_json::to_vec(&compact).unwrap().len();
    for (i, group) in records.groups.iter_mut().enumerate() {
        let Document::Policy(text) = &mut group.document else {
            unreachable!()
        };
        text.extend(std::iter::repeat_n(
            ' ',
            spare / MAX_GROUPS + usize::from(i < spare % MAX_GROUPS),
        ));
        assert!(text.len() <= policy::schema::MAX_DOCUMENT);
    }
    records
}

fn observation(site: &Installation, records: &Records, now: Clock) -> Collection {
    let network = &site.topology.networks[0];
    let bindings = records
        .devices
        .iter()
        .enumerate()
        .map(|(i, device)| Binding {
            device_key: device.key.clone(),
            mac: device.mac,
            admission_id: format!("login-{i}"),
            nas: "nas".into(),
            nas_epoch: "boot".into(),
            session: format!("session-{i}"),
            attachment: "camera".into(),
            generation: 1,
            endpoint: Endpoint {
                address: Ipv4Addr::from_bits(0x0a320001 + i as u32).into(),
                location: Location::Network {
                    mac: device.mac.to_string(),
                    link: network.link.clone(),
                    prefix: network.prefixes[0],
                },
            },
            observations: vec![
                Observation {
                    observed_ms: now.utc_ms,
                    valid_until_ms: None
                };
                4
            ],
        })
        .collect();
    Collection {
        schema: 1,
        topology_generation: 1,
        facts_sequence: 1,
        anchor: now,
        bindings,
        issues: BTreeMap::new(),
        checkpoint: Checkpoint {
            epoch: "epoch".into(),
            cursor: 2 * MAX_DEVICES as u64,
            chain: digest(b"log"),
            retired: Default::default(),
        },
    }
}

#[test]
#[ignore = "run in the optimized capacity suite"]
fn t11_example_limits_and_one_over() {
    let now = clock::sample();
    let site = site();
    let config = Config {
        schema: 1,
        mode: Mode::Shadow,
        installation: Some(site.clone()),
    };
    let mut engine = Engine::start(config, now, None).unwrap();
    let mut records = directory(now);
    let batch = observation(&site, &records, now);
    let full = snapshot(records.clone(), 1, now).unwrap();
    let wire = serde_json::to_vec(&full).unwrap();
    assert_eq!(wire.len(), MAX_SNAPSHOT);
    drop(full);
    for field in ["devices", "groups", "bytes"] {
        let mut excess = records.clone();
        match field {
            "devices" => excess.devices.push(records.devices[0].clone()),
            "groups" => excess.groups.push(records.groups[0].clone()),
            _ => {
                if let Document::Policy(text) = &mut excess.groups[0].document {
                    text.push(' ')
                }
            }
        }
        assert_eq!(snapshot(excess, 1, now), Err(Error::Capacity));
    }
    let start = Instant::now();
    let decoded = strict::decode(&wire, MAX_SNAPSHOT).unwrap();
    engine.directory(decoded, now).unwrap();
    let accept = start.elapsed();
    engine.collect(batch, now).unwrap();
    let compile = Instant::now();
    let plan = engine.prepare(now).unwrap();
    assert_eq!(plan.desired.len(), LIMIT);
    assert!(!plan.report.overflow);
    let compile_us = compile.elapsed().as_micros();
    let start_writer = Instant::now();
    let request = Publish::new(&site.owner_revision, engine.batch().unwrap(), &plan).unwrap();
    let wire = serde_json::to_vec(&request).unwrap();
    let request: Publish = strict::decode(&wire, 32 * 1024 * 1024).unwrap();
    request
        .validate(&site, site.timing.validate(60_000).unwrap(), None, now)
        .unwrap();
    let serial_us = start_writer.elapsed().as_micros();
    let mut token = DYNAMIC;
    let start_plane = Instant::now();
    let plane = Plane::project(
        &request,
        &routes(&site, now),
        now,
        site.timing.validate(60_000).unwrap(),
        None,
        || {
            token += 1;
            Ok(token)
        },
    )
    .unwrap();
    let _manifest = plane.manifest().unwrap();
    let project_us = start_plane.elapsed().as_micros();
    assert_eq!(plane.count(), MAX_DEVICES);
    engine.finish(plan, now, None).unwrap();
    let renewal = Instant::now();
    let again = engine.prepare(now).unwrap();
    let renewal_us = renewal.elapsed().as_micros();
    assert_eq!(again.desired.len(), LIMIT);
    drop(again);
    // One fully replaced group removes two old contributions and
    // offers three new ones, exactly one over the logical ceiling.
    let Document::Policy(text) = &mut records.groups[0].document else {
        unreachable!()
    };
    let mut rule_set: serde_json::Value = serde_json::from_str(text).unwrap();
    let rules = rule_set["rules"].as_array_mut().unwrap();
    let mut replacement = rules[0].clone();
    replacement["id"] = "third".into();
    rules.push(replacement);
    *text = rule_set.to_string();
    let later = Clock {
        utc_ms: now.utc_ms + 1,
        boot_ms: now.boot_ms + 1,
    };
    let reduced = snapshot(records, 2, later).unwrap();
    engine.directory(reduced, later).unwrap();
    let overflow = engine.prepare(later).unwrap();
    assert!(overflow.report.overflow);
    assert_eq!(overflow.desired.len(), LIMIT - 2);
    assert!(
        overflow
            .desired
            .iter()
            .all(|g| g.provenance.group_id != "g0")
    );
    println!(
        "{}",
        json!({"scope":"component_only","snapshot_bytes":MAX_SNAPSHOT,
       "devices":MAX_DEVICES,"groups":MAX_GROUPS,"contributions":LIMIT,"kernel_cells":plane.count(),
       "accept_us":accept.as_micros(),"compile_us":compile_us,"writer_bytes":wire.len(),"writer_codec_us":serial_us,
       "projection_us":project_us,"renewal_us":renewal_us,
       "process_high_water":std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|l|l.starts_with("VmHWM:"))})
    );
}

#[test]
#[ignore = "requires real reserved objects in the isolated Netlink test namespace"]
fn t11_isolated_capacity() {
    use linux::nft::{
        install::Backend,
        seal::{Seal, fingerprint},
    };
    use linux::writer::Outcome;
    assert_eq!(std::env::var("RPA_DISPOSABLE_NET").as_deref(), Ok("1"));
    assert_eq!(std::fs::read_dir("/sys/class/net").unwrap().count(), 3);
    let t = clock::sample();
    let site = site();
    let records = directory(t);
    let mut batch = observation(&site, &records, t);
    let config = Config {
        schema: 1,
        mode: Mode::Shadow,
        installation: Some(site.clone()),
    };
    let mut engine = Engine::start(config, t, None).unwrap();
    engine
        .directory(snapshot(records, 1, t).unwrap(), t)
        .unwrap();
    let profile = site.timing.validate(60_000).unwrap();
    let seal = Seal {
        schema: 1,
        owner_revision: site.owner_revision.clone(),
        topology_generation: 1,
        kernel_sha256: fingerprint().unwrap().1,
        ruleset_sha256: digest(b"rules"),
        extension_sha256: digest(b"program"),
        interfaces: BTreeSet::from(["lan0".into(), "lan1".into()]),
    };
    let mut writer = Backend::open(seal, site.clone(), profile).unwrap();
    let mut token = DYNAMIC;
    // Directory I/O and construction run on the separate reader in
    // deployment. Include snapshot acceptance in the owner's timings.
    let mut fresh = directory(clock::sample());
    fresh.groups[0].members.clear();
    let when = clock::sample();
    let latest = observation(&site, &fresh, when);
    let mut update = Some(snapshot(fresh, 2, when).unwrap());
    for i in 0..14 {
        let start = Instant::now();
        batch.anchor = clock::sample();
        if i == 4 {
            for (old, new) in batch.bindings.iter_mut().zip(&latest.bindings) {
                old.observations.clone_from(&new.observations);
            }
            engine
                .directory(update.take().unwrap(), batch.anchor)
                .unwrap();
        }
        if i == 3 {
            batch.bindings.pop();
        }
        let scenario = match i {
            12 => {
                batch.bindings.truncate(1);
                "slow_small"
            }
            13 => {
                batch.bindings.clear();
                "withdraw"
            }
            _ => "maximum",
        };
        let route = routes(&site, batch.anchor);
        engine.collect(batch.clone(), batch.anchor).unwrap();
        let plan = engine.prepare(clock::sample()).unwrap();
        let request = Publish::new(&site.owner_revision, &batch, &plan).unwrap();
        assert_eq!(request.grants.len(), batch.bindings.len());
        let wire = serde_json::to_vec(&request).unwrap();
        let request: Publish = strict::decode(&wire, 32 * 1024 * 1024).unwrap();
        let publish = Instant::now();
        let mut checks = 0;
        let response = writer.publish(
            &request,
            &route,
            || {
                checks += 1;
                if i == 12 && checks == 2 {
                    // Consume time after arming but before staging the
                    // single survivor. The writer must keep the old anchor.
                    std::thread::sleep(std::time::Duration::from_millis(125));
                }
                Ok(clock::sample())
            },
            || {
                token += 1;
                Ok(token)
            },
            || Ok(()),
        );
        let elapsed = start.elapsed();
        println!(
            "{}",
            json!({"scope":"namespace_only","scenario":scenario,"iteration":i,"bindings":batch.bindings.len(),"kernel_us":publish.elapsed().as_micros(),
            "total_us":elapsed.as_micros(),"failure":response.as_ref().err().map(ToString::to_string)})
        );
        let response = response.unwrap();
        assert_eq!(response.outcome, Outcome::Verified);
        assert_eq!(response.entries, batch.bindings.len());
        if i == 12 {
            assert_eq!(response.entries, 1);
            assert!(response.remaining_ms + 125 < site.timing.withdrawal_ms);
        }
        if i == 13 {
            assert_eq!(response.entries, 0);
        }
        assert!(elapsed.as_millis() < u128::from(site.timing.withdrawal_ms));
        engine.finish(plan, clock::sample(), None).unwrap();
    }
    writer.clear().unwrap();
}
