//! Deterministic bounded mutation campaign shared by CI and local regressions.
//! Reproduce a run with RPA_SEED and RPA_CASES. No external corpus is read.
use evidence::{binding::Facts, directory::Snapshot, ldap, radius::Frame};
use linux::{ipc, nft::plane::Routes, writer::Request};
use policy::{Group, schema::MAX_DOCUMENT, strict};
use reconcile::{config::Config, preview::Preview, state::History};

struct Stream(u64);
impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 17
    }
    fn below(&mut self, limit: usize) -> usize {
        self.next() as usize % limit
    }
    fn mutate(&mut self, data: &mut Vec<u8>) {
        let length = data.len();
        if length == 0 {
            data.push(b'{');
            return;
        }
        let at = self.below(length);
        let end = at + 1 + self.below(length - at);
        match self.below(6) {
            0 => {
                data.drain(at..end);
            }
            1 if length < MAX_DOCUMENT => {
                data.extend_from_within(at..end);
            }
            2 => data[at] ^= 1 << self.below(8),
            3 => data.insert(at, self.next() as u8),
            4 => data[at] = b"{}[\"\\\x00]1234567890:,\n"[self.below(20)],
            _ => data.truncate(end),
        }
    }
}

fn parameter(name: &str, fallback: u64) -> u64 {
    std::env::var(name)
        .ok()
        .map(|n| n.parse().expect("numeric parameter"))
        .unwrap_or(fallback)
}

#[test]
fn t02_fuzz_policy_frames_state_and_requests() {
    let seed = parameter("RPA_SEED", 0x2c0ffee);
    let cases = parameter("RPA_CASES", 2_000).clamp(1, 1_000_000);
    eprintln!("RPA_SEED={seed} RPA_CASES={cases}");
    let mut stream = Stream(seed);
    let corpus:&[&[u8]]=&[
        br#"{"schema_version":3,"rules":[{"id":"x","direction":"from_device","protocol":"tcp","ports":[1,443,65535],"peer":{"cidr":"::/0"},"reason":"test"}]}"#,
        include_bytes!("../../../examples/ldap/samba_ad.json"),
        include_bytes!("../../../examples/ldap/authentik.json"),
        br#"{"schema":1,"mode":"disabled"}"#,
        br#"{"withdraw":{}}"#,
        br#"{"inspect":{}}"#,
        br#"{"schema":1,"topology_generation":1,"sequence":2,"before":[],"after":[],"ownership":[]}"#,
        br#"{"schema":1,"writer_epoch":1,"generation":0,"topology_generation":0,"facts_sequence":0,"ownership":{}}"#,
        br#"{"schema":1,"generation":1,"sampled":{"utc_ms":1,"boot_ms":1},"topology_generation":1,"interfaces":{},"routes":[],"wan_online":false,"unsupported_paths":0}"#,
        b"LRP1\x00\x00\x00\x20",
    ];
    for _ in 0..cases {
        let mut data = corpus[stream.below(corpus.len())].to_vec();
        for _ in 0..stream.below(8) {
            stream.mutate(&mut data)
        }
        let mut header = [0; 8];
        if data.len() >= 8 {
            header.copy_from_slice(&data[..8])
        }
        let size = u32::from_be_bytes(header[4..].try_into().unwrap()) as usize;
        let parsed = ipc::length(header, MAX_DOCUMENT);
        assert_eq!(
            parsed.is_ok(),
            header.starts_with(b"LRP1") && (1..=MAX_DOCUMENT).contains(&size)
        );
        if let Ok(group) = Group::parse(&data) {
            assert!(group.rules().len() <= 64);
            assert_eq!(group, Group::parse(&data).unwrap());
        }
        if let Ok(config) = strict::decode::<Config>(&data, MAX_DOCUMENT) {
            let _ = config.validate();
        }
        if let Ok(config) = strict::decode::<ldap::Config>(&data, MAX_DOCUMENT) {
            let _ = config.validate();
        }
        let _ = strict::decode::<Snapshot>(&data, MAX_DOCUMENT);
        let _ = strict::decode::<Frame>(&data, MAX_DOCUMENT);
        let _ = strict::decode::<Facts>(&data, MAX_DOCUMENT);
        let _ = strict::decode::<Routes>(&data, MAX_DOCUMENT);
        let _ = strict::decode::<Request>(&data, MAX_DOCUMENT);
        let _ = strict::decode::<Preview>(&data, MAX_DOCUMENT);
        let _ = strict::decode::<History>(&data, MAX_DOCUMENT);
    }
}
