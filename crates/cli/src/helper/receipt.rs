//! Check an accounting position without granting the helper access to
//! accounting records. Never hold the producer's lock across an IPC call.
use crate::collector::Fence;
use evidence::radius::{JournalError, Position};
use linux::{clock, ipc, writer::Error};
use policy::timing::{Clock, Profile};
use std::{path::Path, time::Duration};

pub(super) fn check(
    position: &Position,
    collector: u32,
    profile: Profile,
    anchor: Clock,
    routes: Clock,
) -> Result<(), Error> {
    let timing = profile.timing();
    let guard = profile.guard(anchor).earlier(profile.guard(routes));
    verify(
        position,
        guard.boot_ms().saturating_sub(2 * timing.timer_error_ms),
        25.min(timing.withdrawal_ms / 32),
        clock::boot_ms,
        || position.high_water(Path::new("/run/lanrith-radius")),
        |budget| {
            tokio::runtime::Handle::current()
                .block_on(ipc::request(
                    ipc::CONTINUITY,
                    collector,
                    position,
                    512,
                    512,
                    budget,
                ))
                .map_err(|_| Error::Generation)
        },
        || std::thread::sleep(Duration::from_micros(150)),
    )
}

fn verify(
    position: &Position,
    cutoff_ms: u64,
    retry_ms: u64,
    now: impl Fn() -> u64,
    mut read: impl FnMut() -> Result<u64, JournalError>,
    mut confirm: impl FnMut(Duration) -> Result<Fence, Error>,
    mut pause: impl FnMut(),
) -> Result<(), Error> {
    let start = now();
    let until = cutoff_ms.min(start.saturating_add(100));
    let retry_until = until.min(start.saturating_add(retry_ms));
    let mut highest = position.cursor;
    // Both an append during our own read and one during the collector's
    // independent poll consume the same budget. A negative proof is final.
    for attempt in 0..128 {
        let latest_start = if attempt == 0 { until } else { retry_until };
        if now() >= latest_start {
            break;
        }
        match read() {
            Ok(head) => {
                if head < highest {
                    return Err(Error::Generation);
                }
                highest = head;
                let remaining = until.saturating_sub(now());
                if remaining == 0 {
                    break;
                }
                if head == position.cursor {
                    return Ok(());
                }
                match confirm(Duration::from_millis(remaining))? {
                    Fence::Unchanged(p)
                        if p.epoch == position.epoch && p.cursor >= head && now() < until =>
                    {
                        return Ok(());
                    }
                    Fence::Busy {} => {}
                    _ => return Err(Error::Superseded),
                }
            }
            Err(JournalError::Busy) => {}
            Err(_) => return Err(Error::Generation),
        }
        if now() >= retry_until {
            break;
        }
        pause();
    }
    Err(Error::Superseded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn position(cursor: u64) -> Position {
        Position {
            epoch: "epoch".into(),
            cursor,
        }
    }

    #[test]
    fn both_locks_can_clear_but_only_a_new_proof_of_the_latest_head_counts() {
        let time = Cell::new(10);
        let mut reads = [Err(JournalError::Busy), Ok(2), Ok(3)].into_iter();
        let mut proofs = [Fence::Busy {}, Fence::Unchanged(position(3))].into_iter();
        let mut budgets = Vec::new();
        let result = verify(
            &position(1),
            1_000,
            25,
            || time.get(),
            || reads.next().unwrap(),
            |budget| {
                budgets.push(budget.as_millis());
                Ok(proofs.next().unwrap())
            },
            || time.set(time.get() + 6),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(budgets, [94, 88]);
        assert_eq!(reads.len(), 0);
    }

    #[test]
    fn busy_does_not_restart_either_budget_and_cannot_move_a_guard() {
        for (cutoff, expected) in [(10, 0), (17, 2), (1_000, 5)] {
            let time = Cell::new(10);
            let mut attempts = 0;
            let result = verify(
                &position(1),
                cutoff,
                25,
                || time.get(),
                || {
                    attempts += 1;
                    if attempts % 2 == 1 {
                        Err(JournalError::Busy)
                    } else {
                        Ok(2)
                    }
                },
                |_| Ok(Fence::Busy {}),
                || time.set(time.get() + 5),
            );
            assert_eq!(result, Err(Error::Superseded));
            assert_eq!(attempts, expected);
        }
        assert_eq!(
            verify(
                &position(1),
                200,
                25,
                || 0,
                || Err(JournalError::Busy),
                |_| unreachable!(),
                || {}
            ),
            Err(Error::Superseded)
        );
    }

    #[test]
    fn a_late_proof_or_a_suspend_during_a_read_cannot_confirm_continuity() {
        for cutoff in [25, 1000] {
            let time = Cell::new(0);
            assert_eq!(
                verify(
                    &position(1),
                    cutoff,
                    25,
                    || time.get(),
                    || Ok(2),
                    |budget| {
                        assert_eq!(budget.as_millis(), u128::from(cutoff.min(100)));
                        time.set(100);
                        Ok(Fence::Unchanged(position(2)))
                    },
                    || unreachable!()
                ),
                Err(Error::Superseded)
            );
            time.set(0);
            assert_eq!(
                verify(
                    &position(1),
                    cutoff,
                    25,
                    || time.get(),
                    || {
                        time.set(1_000);
                        Ok(1)
                    },
                    |_| unreachable!(),
                    || unreachable!()
                ),
                Err(Error::Superseded)
            );
        }
    }

    #[test]
    fn changed_uncertain_and_regressed_receipts_never_get_another_chance() {
        for response in [
            Fence::Superseded {},
            Fence::Unchanged(position(1)),
            Fence::Unchanged(Position {
                epoch: "other".into(),
                cursor: 4,
            }),
        ] {
            let mut reply = Some(response);
            assert_eq!(
                verify(
                    &position(1),
                    200,
                    25,
                    || 0,
                    || Ok(2),
                    |_| Ok(reply.take().unwrap()),
                    || unreachable!()
                ),
                Err(Error::Superseded)
            );
        }
        let mut reads = [Ok(2), Ok(1)].into_iter();
        assert_eq!(
            verify(
                &position(1),
                200,
                25,
                || 0,
                || reads.next().unwrap(),
                |_| Ok(Fence::Busy {}),
                || {}
            ),
            Err(Error::Generation)
        );
        assert_eq!(
            verify(
                &position(1),
                200,
                25,
                || 0,
                || Err(JournalError::Origin),
                |_| unreachable!(),
                || unreachable!()
            ),
            Err(Error::Generation)
        );
        assert_eq!(
            verify(
                &position(1),
                200,
                25,
                || 0,
                || Ok(2),
                |_| Err(Error::Generation),
                || unreachable!()
            ),
            Err(Error::Generation)
        );
    }
}
