//! Independent expected results from fixture inputs. The oracle never
//! reads compiled rules, normalized intervals or installed elements.
use policy::{
    Group,
    decision::*,
    timing::{Clock, Observation, Timing},
};
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Arc};

fn clock(ms: u64) -> Clock {
    Clock {
        utc_ms: ms,
        boot_ms: ms,
    }
}

fn local(ip: &str, network: &str, prefix: &str) -> Endpoint {
    Endpoint {
        address: ip.parse().unwrap(),
        location: Location::Network {
            link: Attachment {
                network: network.into(),
                interface: format!("lan.{network}"),
                parent: "lan".into(),
                routing_domain: 1,
                incarnation: 9,
                vlan: if network == "home" { 10 } else { 20 },
            },
            prefix: prefix.parse().unwrap(),
            mac: "02:00:00:00:00:42".into(),
        },
    }
}

fn grant(
    device: &Endpoint,
    direction: &str,
    peer: Value,
    end: u64,
    selector: Value,
) -> Contribution {
    let mut input = json!({"id":"rule","direction":direction,"peer":peer,"reason":"fixture"});
    input
        .as_object_mut()
        .unwrap()
        .extend(selector.as_object().unwrap().clone());
    let group = Group::parse(
        json!({"schema_version":3,"rules":[input]})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let deadline = Timing::default()
        .validate(60000)
        .unwrap()
        .lease(
            clock(0),
            &[Observation {
                observed_ms: 0,
                valid_until_ms: Some(end + 150),
            }],
            None,
        )
        .unwrap();
    Contribution {
        device: device.clone(),
        rule: Arc::new(group.rules()[0].clone()),
        deadline,
        provenance: Provenance {
            issuer: "lab".into(),
            group_id: direction.into(),
            revision: "1".into(),
            rule_id: "rule".into(),
            episode: Episode {
                device_id: device.address.to_string(),
                admission_id: "login".into(),
                nas: "switch".into(),
                nas_epoch: "1".into(),
                session: "1".into(),
                attachment: "p1".into(),
                address: device.address,
                ownership_generation: 1,
            },
        },
    }
}

fn tcp(port: u16) -> Transport {
    Transport::Tcp {
        source: 40000.try_into().unwrap(),
        destination: port.try_into().unwrap(),
    }
}

#[test]
fn t01_t02_either_endpoint_static_priority_and_overlapping_subsets() {
    let a = local("10.10.0.1", "home", "10.10.0.0/16");
    let b = local("10.20.0.1", "devices", "10.20.0.0/16");
    let broad = grant(
        &a,
        "from_device",
        json!({"host":"10.20.0.1"}),
        50_000,
        json!({"protocol":"tcp","ports":[{"from":443,"to":444}]}),
    );
    let narrow = grant(
        &b,
        "to_device",
        json!({"network":"home"}),
        75_000,
        json!({"protocol":"tcp","ports":[443]}),
    );
    for active_a in [false, true] {
        for active_b in [false, true] {
            let mut grants = Vec::new();
            if active_a {
                grants.push(broad.clone())
            }
            if active_b {
                grants.push(narrow.clone())
            }
            for ordered in [
                vec![],
                vec![Baseline::Allow, Baseline::Deny],
                vec![Baseline::Deny, Baseline::Allow],
                vec![Baseline::Protected],
                vec![Baseline::Reject],
            ] {
                let baseline = ordered.first().copied().unwrap_or(Baseline::Unmatched);
                for time in [0, 49_999, 50_000, 74_999, 75_000] {
                    for port in 442..=445 {
                        for backwards in [false, true] {
                            let (src, dst) = if backwards { (&b, &a) } else { (&a, &b) };
                            let flow = Initiation {
                                source: src.clone(),
                                destination: dst.clone(),
                                transport: tcp(port),
                            };
                            let contributors =
                                usize::from(active_a && time < 50_000 && matches!(port, 443 | 444))
                                    + usize::from(active_b && time < 75_000 && port == 443);
                            for eligible in [true, false] {
                                let expected = if !backwards && ordered.is_empty() && eligible {
                                    contributors
                                } else {
                                    0
                                };
                                match decide(baseline, eligible, &flow, &grants, clock(time)) {
                                    Decision::Original(result) => {
                                        assert_eq!(result, baseline);
                                        assert_eq!(expected, 0)
                                    }
                                    Decision::Dynamic(matches) => {
                                        assert_eq!(matches.len(), expected)
                                    }
                                }
                                grants.reverse();
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn t02_t06_t07_unenumerated_peers_and_real_service() {
    for v6 in [false, true] {
        let (device, peer_ip, near_ip, prefix, special) = if v6 {
            (
                local("fd20::1", "devices", "fd20::/64"),
                "2001:db8:77::1",
                "2001:db8:78::1",
                "2001:db8:77::/48",
                "::/0",
            )
        } else {
            (
                local("10.20.0.1", "devices", "10.20.0.0/16"),
                "10.30.0.1",
                "10.31.0.1",
                "10.30.0.0/16",
                "0.0.0.0/0",
            )
        };
        for direction in ["from_device", "to_device"] {
            for (selector, internal, external, adjacent) in [
                (json!({"host":peer_ip}), true, true, false),
                (json!({"cidr":prefix}), true, true, false),
                (json!({"cidr":special}), true, true, true),
                (json!({"network":"home"}), true, false, false),
                (json!({"internet":true}), false, true, false),
            ] {
                let permission = grant(
                    &device,
                    direction,
                    selector,
                    5000,
                    json!({"protocol":"tcp","ports":[443]}),
                );
                let home = local(peer_ip, "home", prefix);
                let wan = Endpoint {
                    address: peer_ip.parse().unwrap(),
                    location: Location::Internet {
                        interface: "wan".into(),
                        generation: 3,
                    },
                };
                let site = Endpoint {
                    address: near_ip.parse().unwrap(),
                    location: Location::Routed {
                        interface: "vpn".into(),
                    },
                };
                for (peer, match_peer) in [(home, internal), (wan, external), (site, adjacent)] {
                    let (source, destination) = if direction == "to_device" {
                        (peer, device.clone())
                    } else {
                        (device.clone(), peer)
                    };
                    for port in [442, 443, 444, 8443] {
                        let flow = Initiation {
                            source: source.clone(),
                            destination: destination.clone(),
                            transport: tcp(port),
                        };
                        assert_eq!(
                            permission.permits(&flow, clock(20)),
                            match_peer && port == 443
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn t06_protocol_types_are_family_specific_and_all_includes_portless() {
    let a = local("10.10.0.1", "home", "10.10.0.0/16");
    let b = local("10.20.0.1", "devices", "10.20.0.0/16");
    let mut flow = Initiation {
        source: a.clone(),
        destination: b.clone(),
        transport: tcp(443),
    };
    let all = grant(
        &a,
        "from_device",
        json!({"network":"devices"}),
        10_000,
        json!({"protocol":"all"}),
    );
    let echo = grant(
        &a,
        "from_device",
        json!({"network":"devices"}),
        10_000,
        json!({"protocol":"icmp","types":[8]}),
    );
    for transport in [
        tcp(1),
        Transport::Other(132),
        Transport::Other(47),
        Transport::Udp {
            source: 1.try_into().unwrap(),
            destination: 53.try_into().unwrap(),
        },
    ] {
        flow.transport = transport;
        assert!(all.permits(&flow, clock(1)));
        assert!(!echo.permits(&flow, clock(1)));
    }
    for kind in 0..=255 {
        flow.transport = Transport::Icmp {
            kind,
            code: 0,
            identifier: 123,
        };
        assert_eq!(echo.permits(&flow, clock(1)), kind == 8);
        flow.transport = Transport::Icmpv6 {
            kind,
            code: 0,
            identifier: 123,
        };
        assert!(!all.permits(&flow, clock(1)));
    }
    for protected in [
        "0.0.0.0",
        "127.0.0.1",
        "10.20.255.255",
        "10.20.0.0",
        "ff02::1",
        "::ffff:10.20.0.1",
    ] {
        flow.destination.address = protected.parse::<IpAddr>().unwrap();
        flow.transport = tcp(443);
        assert!(!all.permits(&flow, clock(1)));
    }
}
