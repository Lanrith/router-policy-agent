use crate::{
    COLLECTOR, Failure, HELPER, MAX_BATCH, MAX_CONFIG, READER, RECONCILER, Result,
    collector::Fence, event, identity, read, service,
};
use clap::{Parser, Subcommand};
use linux::{
    clock,
    control::{self, Arm, Serial},
    files, ipc,
    nft::{install::Backend, occupancy, plane::Routes, seal::Seal},
    writer::{Error, Outcome, Publish, Readback, Request},
};
use policy::timing::{Clock, Profile};
use reconcile::config::{Installation, Mode};
use std::{path::Path, time::Duration};

const CONTRACT: &str = "/etc/router-policy-agent/profile-v1.json";
const RULESET: &str = "/etc/nftables.conf";
const EXTENSION: &str = "/usr/share/lanrith/policy-v3.nft";
const ROUTES: &str = "/run/lanrith-policy/routes.json";

#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize the exclusive writer's serial store exactly once.
    Initialize,
    /// Publish only verified, generation-fenced reserved elements.
    Serve,
}

pub(crate) fn contract(site: &Installation) -> Result<Seal> {
    let seal: Seal = read(Path::new(CONTRACT), MAX_CONFIG, Some(0), false)?;
    let rules = files::root(RULESET, MAX_CONFIG * 16)?;
    let extension = files::root(EXTENSION, MAX_CONFIG * 4)?;
    seal.validate(site, &rules, &extension)?;
    Ok(seal)
}

fn route_record() -> std::result::Result<Routes, Error> {
    let bytes =
        files::read(Path::new(ROUTES), MAX_CONFIG, Some(0), true).map_err(|err| match err {
            files::Error::Unavailable => Error::RouteUnavailable,
            files::Error::Replaced => Error::RouteReplaced,
            files::Error::Authority => Error::RouteAuthority,
            files::Error::Capacity => Error::RouteCapacity,
        })?;
    policy::strict::decode(&bytes, MAX_CONFIG).map_err(|err| match err {
        policy::strict::Error::Size => Error::RouteCapacity,
        policy::strict::Error::Syntax => Error::RouteSyntax,
        policy::strict::Error::Shape => Error::RouteShape,
    })
}

struct Proof {
    started: Clock,
    arm: Arm,
    revision: String,
    profile: Profile,
    collector: u32,
    reader: u32,
}

impl Proof {
    fn check(&self, request: &Publish, routes: &Routes) -> std::result::Result<Clock, Error> {
        if request.anchor.boot_ms < self.started.boot_ms {
            return Err(Error::Generation);
        }
        if control::require_arm(&self.revision)? != self.arm {
            return Err(Error::Disabled);
        }
        if !request.grants.is_empty() {
            occupancy::ensure_reserve()?;
        }
        if routes.topology_generation != request.revision.topology_generation {
            return Err(Error::Generation);
        }
        routes.confirm(route_record()?, clock::sample(), self.profile)?;
        let physical = routes
            .interfaces
            .iter()
            .map(|(name, link)| (name, link.index));
        let tunnels = routes
            .mappings
            .iter()
            .map(|mapping| (&mapping.interface, mapping.index));
        let mut checked = std::collections::BTreeSet::new();
        for (name, index) in physical.chain(tunnels) {
            if !checked.insert((name, index)) {
                continue;
            }
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                || name == "."
                || name == ".."
            {
                return Err(Error::Authority);
            }
            let value = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
                .map_err(|_| Error::Link)?;
            if value.trim().parse::<u32>() != Ok(index) {
                return Err(Error::Link);
            }
        }
        let position = &request.position;
        // A concurrent append briefly truncates the locked high-water
        // file. Reopen and authenticate the position after that write,
        // without ever holding a lock across a commit. No retry can move
        // the proposal's original deadline or delay the producer.
        let until =
            clock::boot_ms().saturating_add(4.min(self.profile.timing().withdrawal_ms / 16));
        let head = loop {
            match position.high_water(Path::new("/run/lanrith-radius")) {
                Ok(value) => break value,
                Err(evidence::radius::JournalError::Busy) if clock::boot_ms() < until => {
                    std::thread::sleep(Duration::from_micros(150));
                }
                Err(evidence::radius::JournalError::Busy) => return Err(Error::Superseded),
                Err(_) => return Err(Error::Generation),
            }
        };
        if head > position.cursor {
            // The writer has no permission to read the journal payload.
            // Ask its separately authenticated collector for proof that
            // the intervening events preserved all live session identities.
            let proof: Fence = tokio::runtime::Handle::current()
                .block_on(ipc::request(
                    ipc::CONTINUITY,
                    self.collector,
                    position,
                    512,
                    512,
                    Duration::from_millis(100),
                ))
                .map_err(|_| Error::Generation)?;
            if !matches!(proof, Fence::Unchanged(p) if p.epoch == position.epoch && p.cursor >= head)
            {
                // The producer advanced during this proposal. The old
                // guard predates that receipt and is never extended here.
                return Err(Error::Superseded);
            }
        }
        // The reader fences all previous observations before submitting
        // the next complete read. No directory contents cross this boundary.
        if !crate::reader::receipt::current(self.reader, &request.directory_receipt)
            .map_err(|_| Error::Generation)?
        {
            return Err(Error::Superseded);
        }
        clock::trusted(self.profile).map_err(|_| Error::Clock)
    }
}

fn operation(
    backend: &mut Backend,
    serial: &mut Serial,
    proof: &Proof,
    request: Request,
) -> Result<Readback> {
    Ok(match request {
        Request::Inspect {} => backend.inspect()?,
        Request::Withdraw {} => backend.clear()?,
        Request::Publish(update) => {
            let routes = route_record()?;
            backend.publish(
                &update,
                &routes,
                || proof.check(&update, &routes),
                || serial.issue(),
                || {
                    crate::reader::receipt::activation(
                        Path::new(crate::reader::receipt::VERIFIED),
                        proof.reader,
                    )
                },
            )?
        }
    })
}

async fn serve() -> Result<()> {
    let Some(config) = service(HELPER)? else {
        return Ok(());
    };
    if config.mode != Mode::Enforce {
        return Err(Failure::Mode);
    }
    let profile = config.validate()?.ok_or(Failure::Mode)?;
    let site = config.installation.ok_or(Failure::Mode)?;
    let mut serial = Serial::resume(Path::new(control::WRITER))?;
    let seal = contract(&site)?;
    let mut proof = Proof {
        started: clock::sample(),
        collector: files::account(COLLECTOR)?,
        reader: files::account(READER)?,
        arm: control::require_arm(&site.owner_revision)?,
        revision: site.owner_revision.clone(),
        profile,
    };
    let mut backend = Backend::open(seal, site, profile)?;
    let socket = ipc::bind(ipc::WRITER)?;
    let uid = files::account(RECONCILER)?;
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| Failure::Request)?;
    let mut failures = 0_u64;
    let budget = Duration::from_millis((profile.timing().withdrawal_ms / 5).clamp(20, 400));
    loop {
        let mut stream = tokio::select! {
            _=stop.recv()=>{backend.clear()?;return Ok(())}
            connection=socket.accept()=>connection.map_err(|_|Failure::Request)?.0
        };
        if ipc::authenticate(&stream, uid).is_err() {
            continue;
        }
        let Ok(request) = ipc::receive::<Request>(&mut stream, MAX_BATCH, budget).await else {
            continue;
        };
        let inspect = matches!(request, Request::Inspect {});
        // There is exactly one owner of the control socket and one
        // outstanding Netlink operation. Keep the runtime available to
        // drive a bounded collector proof while the kernel is working.
        let (next_backend, next_serial, next_proof, result) =
            tokio::task::spawn_blocking(move || {
                let answer = operation(&mut backend, &mut serial, &proof, request);
                (backend, serial, proof, answer)
            })
            .await
            .map_err(|_| Failure::Request)?;
        (backend, serial, proof) = (next_backend, next_serial, next_proof);
        let result = match result {
            Ok(result) => result,
            Err(Failure::Writer(Error::Superseded)) => Readback {
                outcome: Outcome::Superseded,
                revision: None,
                inspected_ms: clock::sample().utc_ms,
                entries: 0,
                remaining_ms: 0,
                unsupported: 0,
            },
            Err(error) => {
                if !inspect {
                    let _ = backend.clear();
                }
                if matches!(error, Failure::Writer(Error::Disabled)) {
                    return Err(error);
                }
                failures = failures.saturating_add(1);
                if failures.is_power_of_two() {
                    event(&error.to_string(), failures)
                }
                Readback {
                    outcome: Outcome::Unverified,
                    revision: None,
                    inspected_ms: clock::sample().utc_ms,
                    entries: 0,
                    remaining_ms: 0,
                    unsupported: 0,
                }
            }
        };
        let _ = ipc::send(&mut stream, &result, 4096, budget).await;
    }
}

pub async fn start(options: Options) -> Result<()> {
    match options.command {
        Command::Serve => serve().await,
        Command::Initialize => {
            identity(HELPER)?;
            Serial::initialize(Path::new(control::WRITER))?;
            Ok(())
        }
    }
}
