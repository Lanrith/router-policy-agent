use policy::timing::*;

fn at(ms: u64) -> Clock {
    Clock {
        utc_ms: ms,
        boot_ms: ms + 1_000_000,
    }
}

#[test]
fn t05_clocks_bound_each_lease_and_guard_independently() {
    let profile = Timing::default().validate(60_000).unwrap();
    let mut observations = [
        Observation {
            observed_ms: 0,
            valid_until_ms: None,
        },
        Observation {
            observed_ms: 12_000,
            valid_until_ms: Some(200_000),
        },
        Observation {
            observed_ms: 20_000,
            valid_until_ms: Some(75_000),
        },
        Observation {
            observed_ms: 20_000,
            valid_until_ms: None,
        },
    ];
    let deadline = profile
        .lease(at(25_000), &observations, Some(80_000))
        .unwrap();
    assert_eq!(deadline.remaining(at(25_000)), 49_850);
    assert_eq!(deadline.remaining(at(74_849)), 1);
    assert_eq!(deadline.remaining(at(74_850)), 0);
    assert_eq!(deadline.remaining(at(75_000)), 0);
    observations[0].observed_ms = 30_000;
    assert_eq!(
        profile
            .lease(at(30_000), &observations, Some(80_000))
            .unwrap(),
        deadline
    );
    for (stop, end) in [(40_000, 41_950), (74_000, 74_850)] {
        let cutoff = deadline.earlier(profile.guard(at(stop)));
        assert_eq!(cutoff.remaining(at(end - 1)), 1);
        assert_eq!(cutoff.remaining(at(end)), 0);
        assert_eq!(cutoff.remaining(at(end + 1)), 0);
    }
    let suspended = Clock {
        utc_ms: 30_001,
        boot_ms: at(90_000).boot_ms,
    };
    assert_eq!(deadline.remaining(suspended), 0);
    assert_eq!(suspended.check(at(30_000), profile), Err(Error::Clock));
    assert_eq!(at(1).check(at(2), profile), Err(Error::Clock));
    assert_eq!(
        profile.lease(at(29_000), &observations, None),
        Err(Error::Future)
    );
    assert_eq!(
        profile.lease(at(50_000), &observations, Some(50_000)),
        Err(Error::Expired)
    );
}

#[test]
fn t05_reject_unsafe_profiles_and_validate_nondefaults() {
    let d = Timing::default();
    assert_eq!(
        (
            d.directory_ms,
            d.accounting_ms,
            d.lifetime_ms,
            d.withdrawal_ms
        ),
        (30_000, 60_000, 90_000, 2_000)
    );
    for bad in [
        Timing {
            withdrawal_ms: 0,
            ..d
        },
        Timing {
            withdrawal_ms: 90_000,
            ..d
        },
        Timing {
            withdrawal_ms: 150,
            ..d
        },
        Timing {
            lifetime_ms: 68_250,
            ..d
        },
        Timing {
            accounting_ms: 0,
            ..d
        },
        Timing {
            directory_ms: 9_000,
            ..d
        },
        Timing {
            lifetime_ms: 68_000,
            ..d
        },
        Timing {
            renewal_margin_ms: u64::MAX,
            ..d
        },
        Timing {
            read_ms: 10_001,
            ..d
        },
        Timing {
            clock_error_ms: u64::MAX,
            ..d
        },
    ] {
        assert_eq!(bad.validate(60_000), Err(Error::Timing));
    }
    assert_eq!(d.validate(60_001), Err(Error::Timing));
    let profile = Timing {
        directory_ms: 15_000,
        accounting_ms: 20_000,
        lifetime_ms: 45_000,
        withdrawal_ms: 1_000,
        ..d
    }
    .validate(20_000)
    .unwrap();
    assert_eq!(profile.guard(at(1)).remaining(at(1)), 950);
}

#[test]
fn t05_whole_seconds_bound_lead_lag_and_replay() {
    for (event, delay, expected) in [
        (101, 0, Some(100_000)),
        (102, 0, None),
        (95, 10, Some(90_000)),
        (96, 10, None),
        (85, 10, Some(85_000)),
        (84, 10, None),
        (99, 0, Some(99_000)),
    ] {
        assert_eq!(
            accounting_time(event, delay, 100_999, at(155_000)).ok(),
            expected
        );
    }
    assert_eq!(
        accounting_time(100, 0, 100_001, at(100_000)),
        Err(Error::Future)
    );
}
