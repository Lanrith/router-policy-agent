use policy::{
    Group, Peer, Service,
    schema::{Invalid, MAX_DOCUMENT, utc_millis},
};
use serde_json::{Value, json};

fn rule() -> Value {
    json!({"id":"r1","direction":"to_device","protocol":"tcp","ports":[443],
        "peer":{"network":"home"},"reason":"Camera"})
}

fn group(rules: Value) -> Result<Group, Invalid> {
    Group::parse(&serde_json::to_vec(&json!({"schema_version":3,"rules":rules})).unwrap())
}

#[test]
fn t02_specification_examples_compile_verbatim() {
    let spec = include_str!("../../../docs/policy-agent-specification.md");
    let mut examples = spec
        .split("## 4. Directory policy")
        .nth(1)
        .unwrap()
        .split("## 5. Time")
        .next()
        .unwrap()
        .split("```json\n")
        .skip(1)
        .map(|text| Group::parse(text.split("```").next().unwrap().as_bytes()).unwrap());
    let camera = examples.next().unwrap();
    assert_eq!(camera.rules().len(), 3);
    assert_eq!(camera.rules()[1].peer(), &Peer::Internet);
    assert_eq!(
        camera.rules()[2].expires_ms(),
        utc_millis("2026-12-23T10:00:00Z")
    );
    assert_eq!(examples.next().unwrap().rules()[0].service(), &Service::All);
    assert!(examples.next().is_none());
}

#[test]
fn t02_strict_at_every_level() {
    for raw in [
        r#"{"rules":[],"schema_version":3,"\u0072ules":[]}"#,
        r#"{"schema_version":3.0,"rules":[]}"#,
        r#"{"schema_version":3e0,"rules":[]}"#,
        r#"{"schema_version":2,"rules":[]}"#,
        r#"{"schema_version":3,"rules":[],"action":"allow"}"#,
        r#"{"schema_version":3,"rules":[],"nested":{"x":1,"x":2}}"#,
        r#"[3,[]]"#,
        r#"{"schema_version":3,"rules":[["id","from_device"]]}"#,
        r#"{"schema_version":3,"rules":[{"id":"r","reason":"x","direction":"to_device","protocol":"all","peer":{"internet":true,"internet":true}}]}"#,
        r#"{"schema_version":3,"rules":[{"id":"r","reason":"x","direction":"to_device","protocol":"udp","ports":[{"from":1,"from":2,"to":2}],"peer":{"internet":true}}]}"#,
        r#"{"schema_version":3,"rules":[{"id":"r","reason":"x","direction":"to_device","protocol":"all","protocol":"all","peer":{"internet":true}}]}"#,
    ] {
        assert!(Group::parse(raw.as_bytes()).is_err(), "{raw}");
    }
    assert!(Group::parse(b"{\"x\":\"\xff\"}").is_err());
    assert!(Group::parse(&vec![b' '; MAX_DOCUMENT + 1]).is_err());
    assert!(Group::from_values(&["", ""]).is_err());
    assert!(
        Group::from_values(&[] as &[&str])
            .unwrap()
            .rules()
            .is_empty()
    );
    assert!(group(json!([])).unwrap().rules().is_empty());
    assert!(group(json!([rule(), rule()])).is_err());
}

#[test]
fn t02_one_bad_rule_invalidates_whole_group() {
    for (field, invalid) in [
        ("id", json!(["", "é", "a/b", "a b", "x".repeat(65), 0])),
        (
            "reason",
            json!(["", "\n", "a\u{202e}b", "x".repeat(257), null]),
        ),
        (
            "peer",
            json!([{},{"internet":false},{"internet":1},{"network":""},{"network":"home","internet":true},
            {"cidr":"1.2.3.4/0"},{"cidr":"1.2.3.4"},{"host":"127.0.0.1"},{"host":"0.0.0.0"},{"host":"224.0.0.1"},
            {"host":"01.2.3.4"},{"host":"::ffff:10.0.0.1"},{"host":"ff02::1"},{"host":"fe80::1%eth0"},
            {"host":"2001:db8::1/64"},{"cidr":"::ffff:0:0/96"}]),
        ),
        ("direction", json!(["to", "FROM_DEVICE", "both", null])),
        (
            "protocol",
            json!(["TCP", "icmp", "icmpv6", "all", {}, null]),
        ),
        (
            "ports",
            json!([0,[],[-1],[0],[65536],[1.5],[true],["443"],[{"from":1}],
            [{"from":0,"to":1}],[{"from":443,"to":42}],[{"from":1,"to":2,"other":1}],
            [[1,2]],vec![1;65]]),
        ),
        ("types", json!([[], [1], null])),
        (
            "expires_at",
            json!([
                "2026-02-29T00:00:00Z",
                "2026-01-01T00:00:00.0Z",
                "2026-12-23T10:00:00+00:00",
                "2026-01-01T23:59:60Z",
                "-001-01-01T00:00:00Z",
                "0000-01-01T00:00:00Z",
                null
            ]),
        ),
        ("action", json!(["allow"])),
    ] {
        for value in invalid.as_array().unwrap() {
            let mut bad = rule();
            bad["id"] = json!("sibling");
            bad[field] = value.clone();
            assert!(group(json!([rule(), bad])).is_err(), "{field} {value}");
        }
    }
    for key in ["id", "direction", "protocol", "reason", "ports", "peer"] {
        let mut bad = rule();
        bad.as_object_mut().unwrap().remove(key);
        assert!(group(json!([bad])).is_err(), "{key}");
    }
}

#[test]
fn t02_normalizes_inclusive_intervals_and_arbitrary_prefixes() {
    let mut r = rule();
    r["ports"] = json!([65535,1,{"from":2,"to":44},44,{"from":15,"to":443},65534]);
    for prefix in [
        "0.0.0.0/0",
        "192.0.2.0/31",
        "192.0.2.1/32",
        "::/0",
        "fd00::/64",
        "fd00::/127",
        "fd00::1/128",
    ] {
        r["peer"] = json!({"cidr":prefix});
        let g = group(json!([r])).unwrap();
        let Service::Tcp(intervals) = g.rules()[0].service() else {
            panic!()
        };
        assert_eq!(
            intervals
                .iter()
                .map(|i| (i.from.get(), i.to.get()))
                .collect::<Vec<_>>(),
            [(1, 443), (65534, 65535)]
        );
        assert_eq!(
            g.rules()[0].warnings().contains(&"zero_prefix"),
            prefix.ends_with("/0")
        );
    }
}

#[test]
fn t02_explicit_icmp_types_and_risks() {
    let mut r = rule();
    r.as_object_mut().unwrap().remove("ports");
    for protocol in ["icmp", "icmpv6"] {
        r["protocol"] = json!(protocol);
        for wrong in [
            json!([]),
            json!([256]),
            json!([-1]),
            json!(["8"]),
            json!(null),
        ] {
            r["types"] = wrong;
            assert!(group(json!([r])).is_err());
        }
        r["types"] = json!([0, 128, 255, 0]);
        assert!(group(json!([r])).is_ok());
    }
    r.as_object_mut().unwrap().remove("types");
    r["protocol"] = json!("all");
    r["peer"] = json!({"internet":true});
    let parsed = group(json!([r])).unwrap();
    assert_eq!(
        parsed.rules()[0].warnings(),
        ["internet_ingress", "all_protocols"]
    );
}

#[test]
fn t11_capacity_is_atomic_before_normalization() {
    let mut rules = Vec::new();
    for i in 0..65 {
        let mut raw = rule();
        raw["id"] = json!(i.to_string());
        rules.push(raw);
    }
    assert!(group(json!(rules)).is_err());
    rules.pop();
    assert_eq!(group(json!(rules)).unwrap().rules().len(), 64);
    let mut raw = rule();
    raw["ports"] = json!(vec![1; 64]);
    assert!(group(json!([raw])).is_ok());
}
