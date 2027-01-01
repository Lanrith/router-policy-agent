//! Only the owner provisions chains, maps, sets and hooks.
pub mod install;
pub(crate) mod objects;
pub mod observation;
pub mod occupancy;
pub mod plane;
pub mod seal;
mod wire;
use crate::writer::Error;
type Result<T> = std::result::Result<T, Error>;

pub fn generation() -> Result<u32> {
    let answer = wire::read(wire::Read::Generation, 0, wire::Attributes::default())?;
    wire::be32(&answer.first().ok_or(Error::Kernel)?.body, 1)
}

#[cfg(test)]
mod tests {
    use super::{Error, generation, objects::*};
    #[test]
    #[ignore = "requires a pre-provisioned disposable network namespace"]
    fn isolated_netlink() {
        assert_eq!(std::env::var("RPA_DISPOSABLE_NET").as_deref(), Ok("1"));
        assert_eq!(std::fs::read_dir("/sys/class/net").unwrap().count(), 1);
        let first = generation().unwrap();
        let mut tx = Transaction::new(first).unwrap();
        let gate = Role::Gate(Table::Inet);
        let start = crate::clock::boot_ms();
        let entry = Element::plain(vec![0; 4], start + 1800);
        tx.insert(Bank::A, gate, &[entry], 50).unwrap();
        let next = tx.commit().unwrap();
        assert_ne!(first, next);
        let read = gate.dump(Bank::A).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].key, [0; 4]);
        assert!(valid_duration(
            start + 1800,
            read[0].until,
            start,
            crate::clock::boot_ms(),
            50
        ));
        let mut stale = Transaction::new(first).unwrap();
        stale.clear(Bank::A, gate).unwrap();
        assert!(matches!(
            stale.commit(),
            Err(Error::Generation | Error::Kernel)
        ));
        assert_eq!(gate.dump(Bank::A).unwrap().len(), 1);
        let mut remove = Transaction::new(next).unwrap();
        remove.clear(Bank::A, gate).unwrap();
        remove.commit().unwrap();
        assert!(gate.dump(Bank::A).unwrap().is_empty());
    }
}
