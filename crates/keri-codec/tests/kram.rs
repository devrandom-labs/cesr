//! KRAM timeliness and signature judgment (`keri::KramRequest::judge`).
//!
//! Windows follow keripy `core/kraming.py` (`Kramer.kramit`):
//! `now - d - ml <= mdt <= now + d`, `ml` the short lag for a single-key
//! sender and the long lag for a multi-key one, `xdt <= mdt <= xdt + xl`
//! inside an exchange, strictly newer than the cached datetime, and
//! `0 < sl <= ll <= xl`. Every boundary is checked on both sides and every
//! rejection is its exact typed variant.
#![cfg(feature = "std")]

mod common;

use std::error::Error;
use std::time::Duration;

use cesr::core::primitives::Siger;
use common::{Event, Key, genesis, inception_multi};
use keri::{
    Disposition, EvidenceKind, KeyStateSnapshot, KramAcceptance, KramAuth, KramError, KramPolicy,
    KramPolicyError, KramRequest, KramTransaction, KramWindows, Rejection, TimestampError,
    UtcTimestamp,
};
use keri_events::{KeriEvent, SigningThreshold};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;

const BODY: &[u8] = b"{\"v\":\"KERICAACAAJSONAABa.\",\"t\":\"rpy\",\"dt\":\"stamped\"}";
const NOW: &str = "2026-10-01T12:00:00.000000+00:00";

const WINDOWS: KramWindows = KramWindows {
    drift: Duration::from_secs(1),
    short_lag: Duration::from_secs(10),
    long_lag: Duration::from_mins(1),
    exchange_lag: Duration::from_mins(5),
};

#[allow(
    clippy::expect_used,
    reason = "test fixture: constant WINDOWS is statically valid"
)]
fn policy() -> KramPolicy {
    KramPolicy::try_from(WINDOWS).expect("valid fixed KRAM windows")
}

fn at(text: &str) -> Fallible<UtcTimestamp> {
    Ok(UtcTimestamp::parse(text)?)
}

fn now() -> Fallible<UtcTimestamp> {
    at(NOW)
}

fn snapshot_of(event: &Event) -> Fallible<KeyStateSnapshot> {
    let KeriEvent::Inception(icp) = &event.parsed else {
        return Err("expected an inception".into());
    };
    Ok(KeyStateSnapshot::genesis(icp))
}

/// A single-key sender (`k0`) and its genesis.
struct Single {
    k0: Key,
    event: Event,
}

impl Single {
    fn new() -> Fallible<Self> {
        let k0 = Key::new()?;
        let event = genesis(&k0, &Key::new()?)?;
        Ok(Self { k0, event })
    }
}

/// A two-of-two sender and its genesis.
struct Multi {
    keys: [Key; 2],
    event: Event,
}

impl Multi {
    fn new() -> Fallible<Self> {
        let keys = [Key::new()?, Key::new()?];
        let event = inception_multi(
            &[&keys[0], &keys[1]],
            &Key::new()?,
            SigningThreshold::Simple(2),
        )?;
        Ok(Self { keys, event })
    }
}

const fn request<'a>(
    event: &'a Event,
    datetime: &'a str,
    signatures: &'a [Siger<'a>],
    transaction: KramTransaction,
) -> KramRequest<'a> {
    KramRequest {
        sender: &event.prefix,
        body: BODY,
        datetime,
        signatures,
        transaction,
    }
}

#[test]
fn a_single_key_window_is_inclusive_at_both_ends() -> Fallible<()> {
    let sender = Single::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.k0.sign(BODY, 0)?];
    let earliest = at("2026-10-01T11:59:49.000000+00:00")?;
    let latest = at("2026-10-01T12:00:01.000000+00:00")?;
    for (datetime, expected) in [
        ("2026-10-01T11:59:49.000000+00:00", earliest),
        ("2026-10-01T12:00:01.000000+00:00", latest),
        ("2026-10-01T14:00:01.000000+02:00", latest),
        ("2026-10-01T12:00:00.000000Z", now()?),
    ] {
        let verdict = request(&sender.event, datetime, &sigs, KramTransaction::Message).judge(
            &policy(),
            now()?,
            Some(&state),
            None,
        )?;
        assert_eq!(
            verdict,
            KramAcceptance {
                datetime: expected,
                auth: KramAuth::SingleKey,
                lag: WINDOWS.short_lag,
            },
            "{datetime}"
        );
    }
    let too_old = request(
        &sender.event,
        "2026-10-01T11:59:48.999999+00:00",
        &sigs,
        KramTransaction::Message,
    )
    .judge(&policy(), now()?, Some(&state), None);
    assert!(
        matches!(too_old, Err(KramError::TooOld { datetime, earliest: e })
            if datetime == at("2026-10-01T11:59:48.999999+00:00")? && e == earliest),
        "{too_old:?}"
    );
    let too_new = request(
        &sender.event,
        "2026-10-01T12:00:01.000001+00:00",
        &sigs,
        KramTransaction::Message,
    )
    .judge(&policy(), now()?, Some(&state), None);
    assert!(
        matches!(too_new, Err(KramError::TooNew { datetime, latest: l })
            if datetime == at("2026-10-01T12:00:01.000001+00:00")? && l == latest),
        "{too_new:?}"
    );
    Ok(())
}

#[test]
fn a_multi_key_sender_is_held_to_the_long_lag() -> Fallible<()> {
    let sender = Multi::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.keys[0].sign(BODY, 0)?, sender.keys[1].sign(BODY, 1)?];
    let opening = "2026-10-01T11:58:59.000000+00:00";
    let verdict = request(&sender.event, opening, &sigs, KramTransaction::Message).judge(
        &policy(),
        now()?,
        Some(&state),
        None,
    )?;
    assert_eq!(
        verdict,
        KramAcceptance {
            datetime: at(opening)?,
            auth: KramAuth::MultiKey,
            lag: WINDOWS.long_lag,
        }
    );
    let late = request(
        &sender.event,
        "2026-10-01T11:58:58.999999+00:00",
        &sigs,
        KramTransaction::Message,
    )
    .judge(&policy(), now()?, Some(&state), None);
    assert!(
        matches!(late, Err(KramError::TooOld { earliest, .. }) if earliest == at(opening)?),
        "{late:?}"
    );

    let single = Single::new()?;
    let single_snapshot = snapshot_of(&single.event)?;
    let single_state = single_snapshot.view();
    let single_sigs = [single.k0.sign(BODY, 0)?];
    let held_short = request(
        &single.event,
        opening,
        &single_sigs,
        KramTransaction::Message,
    )
    .judge(&policy(), now()?, Some(&single_state), None);
    assert!(
        matches!(held_short, Err(KramError::TooOld { earliest, .. })
            if earliest == at("2026-10-01T11:59:49.000000+00:00")?),
        "{held_short:?}"
    );
    Ok(())
}

#[test]
fn an_exchange_request_must_fall_inside_its_transaction() -> Fallible<()> {
    let sender = Single::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.k0.sign(BODY, 0)?];
    let datetime = "2026-10-01T11:59:55.000000+00:00";
    let judge = |started: &str| -> Fallible<Result<KramAcceptance, KramError>> {
        let transaction = KramTransaction::Exchange {
            started: at(started)?,
        };
        Ok(request(&sender.event, datetime, &sigs, transaction).judge(
            &policy(),
            now()?,
            Some(&state),
            None,
        ))
    };
    for started in [
        "2026-10-01T11:59:55.000000+00:00",
        "2026-10-01T11:54:55.000000+00:00",
        "2026-10-01T11:58:00.000000+00:00",
    ] {
        assert_eq!(
            judge(started)?.map(|a| a.datetime).ok(),
            Some(at(datetime)?),
            "{started}"
        );
    }
    for (started, closes) in [
        (
            "2026-10-01T11:59:55.000001+00:00",
            "2026-10-01T12:04:55.000001+00:00",
        ),
        (
            "2026-10-01T11:54:54.999999+00:00",
            "2026-10-01T11:59:54.999999+00:00",
        ),
    ] {
        let rejected = judge(started)?;
        assert!(
            matches!(rejected, Err(KramError::OutsideExchange { datetime: d, started: s, closes: c })
                if d == at(datetime)? && s == at(started)? && c == at(closes)?),
            "{started}: {rejected:?}"
        );
    }
    Ok(())
}

#[test]
fn a_request_must_be_strictly_newer_than_the_cached_one() -> Fallible<()> {
    let sender = Single::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.k0.sign(BODY, 0)?];
    let req = request(&sender.event, NOW, &sigs, KramTransaction::Message);
    let accepted = req.judge(&policy(), now()?, Some(&state), None)?;
    let replay = req.judge(&policy(), now()?, Some(&state), Some(accepted.datetime));
    assert!(
        matches!(replay, Err(KramError::NotNewer { datetime, cached })
            if datetime == accepted.datetime && cached == accepted.datetime),
        "{replay:?}"
    );
    assert_eq!(
        replay.as_ref().map_err(KramError::disposition).err(),
        Some(Disposition::Terminal)
    );
    let just_older = UtcTimestamp::from_unix_nanos(accepted.datetime.unix_nanos() - 1);
    assert_eq!(
        req.judge(&policy(), now()?, Some(&state), Some(just_older))?,
        accepted
    );
    let just_newer = UtcTimestamp::from_unix_nanos(accepted.datetime.unix_nanos() + 1);
    let rollback = req.judge(&policy(), now()?, Some(&state), Some(just_newer));
    assert!(
        matches!(rollback, Err(KramError::NotNewer { datetime, cached })
            if datetime == accepted.datetime && cached == just_newer),
        "{rollback:?}"
    );
    // keripy checks the cache before it looks up key state.
    let no_state = req.judge(&policy(), now()?, None, Some(accepted.datetime));
    assert!(
        matches!(no_state, Err(KramError::NotNewer { .. })),
        "{no_state:?}"
    );
    Ok(())
}

#[test]
fn missing_sender_state_awaits_and_unsigned_or_wrong_evidence_is_terminal() -> Fallible<()> {
    let sender = Single::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.k0.sign(BODY, 0)?];

    let unsigned = request(&sender.event, NOW, &[], KramTransaction::Message).judge(
        &policy(),
        now()?,
        Some(&state),
        None,
    );
    assert!(
        matches!(unsigned, Err(KramError::MissingSignatures)),
        "{unsigned:?}"
    );
    assert_eq!(
        unsigned.map_err(|e| e.disposition()).err(),
        Some(Disposition::Terminal)
    );

    let stateless = request(&sender.event, NOW, &sigs, KramTransaction::Message).judge(
        &policy(),
        now()?,
        None,
        None,
    );
    assert!(
        matches!(stateless, Err(KramError::MissingSenderState)),
        "{stateless:?}"
    );
    assert_eq!(
        stateless.map_err(|e| e.disposition()).err(),
        Some(Disposition::Awaiting(EvidenceKind::KramSenderState))
    );

    let other = Single::new()?;
    let other_snapshot = snapshot_of(&other.event)?;
    let other_state = other_snapshot.view();
    let mismatched = request(&sender.event, NOW, &sigs, KramTransaction::Message).judge(
        &policy(),
        now()?,
        Some(&other_state),
        None,
    );
    assert!(
        matches!(mismatched, Err(KramError::SenderStateMismatch)),
        "{mismatched:?}"
    );

    let forged = [sender.k0.sign(b"another body", 0)?];
    let bad = request(&sender.event, NOW, &forged, KramTransaction::Message).judge(
        &policy(),
        now()?,
        Some(&state),
        None,
    );
    assert!(
        matches!(
            bad,
            Err(KramError::Signatures(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "{bad:?}"
    );
    assert_eq!(
        bad.map_err(|e| e.disposition()).err(),
        Some(Disposition::Terminal)
    );
    Ok(())
}

/// Nothing authenticates a request with no signatures, so no other defect
/// — an expired datetime, a replayed one, an unknown sender, a closed
/// exchange — turns it into one a host would park.
#[test]
fn an_unsigned_request_is_terminal_whatever_else_is_wrong() -> Fallible<()> {
    let sender = Single::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let clock = now()?;
    let closed = KramTransaction::Exchange {
        started: at("2026-10-01T12:30:00.000000+00:00")?,
    };
    for (datetime, sender_state, cached, transaction) in [
        (NOW, Some(&state), None, KramTransaction::Message),
        (NOW, None, None, KramTransaction::Message),
        ("1970-01-01T00:00:00Z", None, None, KramTransaction::Message),
        (NOW, None, Some(clock), KramTransaction::Message),
        (NOW, None, None, closed),
    ] {
        let unsigned = request(&sender.event, datetime, &[], transaction).judge(
            &policy(),
            clock,
            sender_state,
            cached,
        );
        assert!(
            matches!(unsigned, Err(KramError::MissingSignatures)),
            "{datetime}: {unsigned:?}"
        );
        assert_eq!(
            unsigned.map_err(|e| e.disposition()).err(),
            Some(Disposition::Terminal),
            "{datetime}"
        );
    }
    Ok(())
}

/// Without the sender's key state a signed request is held to the widest
/// window any sender gets — `now - drift - long_lag ..= now + drift` — so
/// it awaits key state exactly when some key state could make it timely.
#[test]
fn a_request_without_sender_state_is_held_to_the_widest_window() -> Fallible<()> {
    let sender = Single::new()?;
    let sigs = [sender.k0.sign(BODY, 0)?];
    let clock = now()?;
    let stateless = |datetime: &str| {
        request(&sender.event, datetime, &sigs, KramTransaction::Message).judge(
            &policy(),
            clock,
            None,
            None,
        )
    };
    let opening = at("2026-10-01T11:58:59.000000+00:00")?;
    let closing = at("2026-10-01T12:00:01.000000+00:00")?;

    for datetime in [
        "2026-10-01T11:58:59.000000+00:00",
        "2026-10-01T11:59:00.000000+00:00",
        NOW,
        "2026-10-01T12:00:01.000000+00:00",
    ] {
        let awaiting = stateless(datetime);
        assert!(
            matches!(awaiting, Err(KramError::MissingSenderState)),
            "{datetime}: {awaiting:?}"
        );
        assert_eq!(
            awaiting.map_err(|e| e.disposition()).err(),
            Some(Disposition::Awaiting(EvidenceKind::KramSenderState)),
            "{datetime}"
        );
    }
    for datetime in [
        "2026-10-01T11:58:58.999999+00:00",
        "1970-01-01T00:00:00.000000+00:00",
    ] {
        let too_old = stateless(datetime);
        assert!(
            matches!(too_old, Err(KramError::TooOld { datetime: d, earliest })
                if d == at(datetime)? && earliest == opening),
            "{datetime}: {too_old:?}"
        );
        assert_eq!(
            too_old.map_err(|e| e.disposition()).err(),
            Some(Disposition::Terminal),
            "{datetime}"
        );
    }
    let just_late = "2026-10-01T12:00:01.000001+00:00";
    let too_new = stateless(just_late);
    assert!(
        matches!(too_new, Err(KramError::TooNew { datetime, latest })
            if datetime == at(just_late)? && latest == closing),
        "{too_new:?}"
    );
    assert_eq!(
        too_new.map_err(|e| e.disposition()).err(),
        Some(Disposition::Terminal)
    );

    // Inside the long lag but past the short one: it waits for key state,
    // and a single-key state then rejects it on that sender's own window.
    let snapshot = snapshot_of(&sender.event)?;
    let held_short = request(
        &sender.event,
        "2026-10-01T11:59:00.000000+00:00",
        &sigs,
        KramTransaction::Message,
    )
    .judge(&policy(), clock, Some(&snapshot.view()), None);
    assert!(
        matches!(held_short, Err(KramError::TooOld { earliest, .. })
            if earliest == at("2026-10-01T11:59:49.000000+00:00")?),
        "{held_short:?}"
    );
    Ok(())
}

#[test]
fn a_request_without_sender_state_must_fall_inside_its_exchange() -> Fallible<()> {
    let sender = Single::new()?;
    let sigs = [sender.k0.sign(BODY, 0)?];
    let clock = now()?;
    let datetime = "2026-10-01T11:59:55.000000+00:00";
    let stateless = |started: UtcTimestamp| {
        request(
            &sender.event,
            datetime,
            &sigs,
            KramTransaction::Exchange { started },
        )
        .judge(&policy(), clock, None, None)
    };

    for started in [
        "2026-10-01T11:59:55.000000+00:00",
        "2026-10-01T11:54:55.000000+00:00",
    ] {
        let awaiting = stateless(at(started)?);
        assert!(
            matches!(awaiting, Err(KramError::MissingSenderState)),
            "{started}: {awaiting:?}"
        );
    }
    for (started, closes) in [
        (
            "2026-10-01T11:59:55.000001+00:00",
            "2026-10-01T12:04:55.000001+00:00",
        ),
        (
            "2026-10-01T11:54:54.999999+00:00",
            "2026-10-01T11:59:54.999999+00:00",
        ),
    ] {
        let outside = stateless(at(started)?);
        assert!(
            matches!(outside, Err(KramError::OutsideExchange { datetime: d, started: s, closes: c })
                if d == at(datetime)? && s == at(started)? && c == at(closes)?),
            "{started}: {outside:?}"
        );
        assert_eq!(
            outside.map_err(|e| e.disposition()).err(),
            Some(Disposition::Terminal),
            "{started}"
        );
    }
    Ok(())
}

#[test]
fn a_partially_signed_multi_key_request_awaits_signatures() -> Fallible<()> {
    let sender = Multi::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.keys[0].sign(BODY, 0)?];
    let partial = request(&sender.event, NOW, &sigs, KramTransaction::Message).judge(
        &policy(),
        now()?,
        Some(&state),
        None,
    );
    assert!(
        matches!(
            partial,
            Err(KramError::Signatures(Rejection::MissingSignatures {
                verified: 1
            }))
        ),
        "{partial:?}"
    );
    assert_eq!(
        partial.map_err(|e| e.disposition()).err(),
        Some(Disposition::Awaiting(EvidenceKind::Signatures))
    );
    Ok(())
}

#[test]
fn a_malformed_datetime_is_rejected_before_anything_else() -> Fallible<()> {
    let sender = Single::new()?;
    let rejected = request(
        &sender.event,
        "2026-10-01 12:00:00Z",
        &[],
        KramTransaction::Message,
    )
    .judge(&policy(), now()?, None, None);
    assert!(
        matches!(
            rejected,
            Err(KramError::Timestamp(TimestampError::Grammar { at: 10 }))
        ),
        "{rejected:?}"
    );
    Ok(())
}

#[test]
fn a_window_bound_outside_the_instant_range_overflows() -> Fallible<()> {
    let sender = Single::new()?;
    let snapshot = snapshot_of(&sender.event)?;
    let state = snapshot.view();
    let sigs = [sender.k0.sign(BODY, 0)?];
    for clock in [i128::MIN, i128::MAX] {
        let rejected = request(&sender.event, NOW, &sigs, KramTransaction::Message).judge(
            &policy(),
            UtcTimestamp::from_unix_nanos(clock),
            Some(&state),
            None,
        );
        assert!(
            matches!(rejected, Err(KramError::WindowOverflow)),
            "{clock}: {rejected:?}"
        );
    }
    Ok(())
}

#[test]
fn policies_must_order_their_lags() {
    let with = |short_lag, long_lag, exchange_lag| {
        KramPolicy::try_from(KramWindows {
            drift: Duration::ZERO,
            short_lag,
            long_lag,
            exchange_lag,
        })
    };
    let s = Duration::from_millis;
    assert_eq!(with(s(0), s(1), s(1)), Err(KramPolicyError::ZeroShortLag));
    assert_eq!(
        with(s(2), s(1), s(3)),
        Err(KramPolicyError::ShortLagExceedsLongLag {
            short_lag: s(2),
            long_lag: s(1)
        })
    );
    assert_eq!(
        with(s(1), s(3), s(2)),
        Err(KramPolicyError::LongLagExceedsExchangeLag {
            long_lag: s(3),
            exchange_lag: s(2)
        })
    );
    let equal = with(s(1), s(1), s(1)).map(|p| p.windows());
    assert_eq!(
        equal,
        Ok(KramWindows {
            drift: Duration::ZERO,
            short_lag: s(1),
            long_lag: s(1),
            exchange_lag: s(1),
        })
    );
}

/// `2026-10-01T12:00:00Z` shifted by `offset_micros`, as UTC text; the
/// tested range stays within the day.
fn stamped(offset_micros: i64) -> String {
    let micros_of_day = 12 * 3_600 * 1_000_000 + offset_micros;
    let (seconds, micros) = (micros_of_day / 1_000_000, micros_of_day % 1_000_000);
    format!(
        "2026-10-01T{:02}:{:02}:{:02}.{micros:06}+00:00",
        seconds / 3_600,
        seconds / 60 % 60,
        seconds % 60
    )
}

const OPENING_MICROS: i64 = -11_000_000;
const CLOSING_MICROS: i64 = 1_000_000;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_single_key_request_is_timely_exactly_inside_the_window(
        offset in prop_oneof![
            Just(OPENING_MICROS - 1),
            Just(OPENING_MICROS),
            Just(OPENING_MICROS + 1),
            Just(0i64),
            Just(CLOSING_MICROS - 1),
            Just(CLOSING_MICROS),
            Just(CLOSING_MICROS + 1),
            -30_000_000i64..30_000_000,
        ],
    ) {
        let sender = Single::new().unwrap();
        let snapshot = snapshot_of(&sender.event).unwrap();
        let state = snapshot.view();
        let sigs = [sender.k0.sign(BODY, 0).unwrap()];
        let text = stamped(offset);
        let verdict = request(&sender.event, &text, &sigs, KramTransaction::Message)
            .judge(&policy(), now().unwrap(), Some(&state), None);
        match verdict {
            Ok(acceptance) => prop_assert!(
                (OPENING_MICROS..=CLOSING_MICROS).contains(&offset),
                "{text} accepted as {acceptance:?}"
            ),
            Err(KramError::TooOld { .. }) => prop_assert!(offset < OPENING_MICROS, "{text}"),
            Err(KramError::TooNew { .. }) => prop_assert!(offset > CLOSING_MICROS, "{text}"),
            Err(other) => prop_assert!(false, "{text}: {other:?}"),
        }
    }

    #[test]
    fn an_offset_date_time_is_its_utc_instant(
        seconds_of_day in 3_600u32..82_800,
        offset_minutes in -1_439i32..=1_439,
    ) {
        let local = |seconds: u32| {
            format!("{:02}:{:02}:{:02}", seconds / 3_600, seconds / 60 % 60, seconds % 60)
        };
        let magnitude = offset_minutes.unsigned_abs();
        let sign = if offset_minutes < 0 { '-' } else { '+' };
        let offset_text = format!("{sign}{:02}:{:02}", magnitude / 60, magnitude % 60);
        let with_offset = at(&format!("2026-10-01T{}{offset_text}", local(seconds_of_day))).unwrap();
        let as_utc = at(&format!("2026-10-01T{}Z", local(seconds_of_day))).unwrap();
        prop_assert_eq!(
            with_offset.unix_nanos(),
            as_utc.unix_nanos() - i128::from(offset_minutes) * 60 * 1_000_000_000
        );
    }
}
