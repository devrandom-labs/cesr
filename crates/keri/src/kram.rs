//! KRAM (KERI Request Authentication Mechanism) timeliness and signature
//! judgment, pure and clock-free.
//!
//! Semantics follow keripy `core/kraming.py` (`Kramer.kramit`): a request is
//! timely when its datetime `mdt` satisfies `rdt - d - ml <= mdt <= rdt + d`
//! against the host's clock `rdt`, drift `d`, and message lag `ml` — the
//! short lag `sl` when the sender's current key list has one key, the long
//! lag `ll` when it has several (`len(kever.verfers) == 1`). A request inside
//! an exchange transaction must also satisfy `xdt <= mdt <= xdt + xl`
//! against the transaction's start `xdt`. A request must be strictly newer
//! than the host's cached datetime for the same cache key
//! (`Kramer._isNewerMdt`). Lags satisfy `0 < sl <= ll <= xl`
//! (`Kramer._parseValidateCtyp`).
//!
//! One check runs earlier than keripy's: a request whose sender state the
//! host has not supplied is first held to the widest window any sender
//! gets — the long lag, and its exchange — so a request no key state could
//! make timely is rejected and never waits for one. keripy cues a key-state
//! fetch before it looks at the window.
//!
//! The host owns the clock, the cache and the key-state store: it passes
//! `now`, the cached datetime, and the sender's accepted key state in, and
//! persists the returned [`KramAcceptance`]. Seal-reference authentication
//! (keripy `asr`), multi-delivery signature accumulation, denial lists and
//! cache pruning are host concerns this judgment does not perform.

use core::time::Duration;

use cesr::core::primitives::Siger;
use keri_events::Identifier;

use crate::authority::Authority;
use crate::error::{Disposition, EvidenceKind, Rejection};
use crate::state::KeyState;
use crate::timestamp::{TimestampError, UtcTimestamp};

/// The four configured KRAM windows (keripy `CacheTypeRecord` `d`, `sl`,
/// `ll`, `xl`), unvalidated. [`KramPolicy::try_from`] checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KramWindows {
    /// Clock drift tolerated in either direction (`d`).
    pub drift: Duration,
    /// Lag accepted for a single-key sender (`sl`).
    pub short_lag: Duration,
    /// Lag accepted for a multi-key sender (`ll`).
    pub long_lag: Duration,
    /// How long an exchange transaction stays open (`xl`).
    pub exchange_lag: Duration,
}

/// KRAM windows that satisfy `0 < short_lag <= long_lag <= exchange_lag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KramPolicy {
    windows: KramWindows,
}

impl KramPolicy {
    /// The validated windows.
    #[must_use]
    pub const fn windows(&self) -> KramWindows {
        self.windows
    }

    /// The lag a sender with `auth` keys is held to.
    #[must_use]
    pub const fn lag(&self, auth: KramAuth) -> Duration {
        match auth {
            KramAuth::SingleKey => self.windows.short_lag,
            KramAuth::MultiKey => self.windows.long_lag,
        }
    }
}

impl TryFrom<KramWindows> for KramPolicy {
    type Error = KramPolicyError;

    fn try_from(windows: KramWindows) -> Result<Self, Self::Error> {
        let KramWindows {
            short_lag,
            long_lag,
            exchange_lag,
            ..
        } = windows;
        if short_lag.is_zero() {
            return Err(KramPolicyError::ZeroShortLag);
        }
        if short_lag > long_lag {
            return Err(KramPolicyError::ShortLagExceedsLongLag {
                short_lag,
                long_lag,
            });
        }
        if long_lag > exchange_lag {
            return Err(KramPolicyError::LongLagExceedsExchangeLag {
                long_lag,
                exchange_lag,
            });
        }
        Ok(Self { windows })
    }
}

/// [`KramWindows`] that violate `0 < short_lag <= long_lag <= exchange_lag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KramPolicyError {
    /// The short lag is zero, so no request could ever be timely.
    #[error("KRAM short lag must be positive")]
    ZeroShortLag,
    /// A single-key sender would get a longer window than a multi-key one.
    #[error("KRAM short lag {short_lag:?} exceeds long lag {long_lag:?}")]
    ShortLagExceedsLongLag {
        /// The configured short lag.
        short_lag: Duration,
        /// The configured long lag.
        long_lag: Duration,
    },
    /// A message window would outlast the exchange that contains it.
    #[error("KRAM long lag {long_lag:?} exceeds exchange lag {exchange_lag:?}")]
    LongLagExceedsExchangeLag {
        /// The configured long lag.
        long_lag: Duration,
        /// The configured exchange lag.
        exchange_lag: Duration,
    },
}

/// The signature authentication kind, from the sender's current key count
/// (keripy `assk` / `asmk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KramAuth {
    /// One current key: the short lag applies.
    SingleKey,
    /// Several current keys: the long lag applies, since signatures may
    /// arrive over several deliveries.
    MultiKey,
}

/// Whether a request stands alone or belongs to an exchange transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KramTransaction {
    /// A non-transactioned request, judged against the message window only.
    Message,
    /// A request in an exchange transaction that started at `started`
    /// (the `xip`'s datetime, keripy `xdt`).
    Exchange {
        /// The transaction's start.
        started: UtcTimestamp,
    },
}

/// One signed request to judge, as the host extracted it from the wire.
#[derive(Debug, Clone, Copy)]
pub struct KramRequest<'a> {
    /// The sender the body names (`i`).
    pub sender: &'a Identifier<'a>,
    /// The exact body bytes the signatures cover.
    pub body: &'a [u8],
    /// The body's `dt` text, covered by its SAID.
    pub datetime: &'a str,
    /// The sender's indexed signatures over `body`, unverified.
    pub signatures: &'a [Siger<'a>],
    /// The request's transaction context.
    pub transaction: KramTransaction,
}

/// What the host caches when it accepts a request (keripy
/// `MsgCacheRecord` `mdt`/`ml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KramAcceptance {
    /// The request's datetime: the next request must be strictly newer.
    pub datetime: UtcTimestamp,
    /// The authentication kind the sender's key state selected.
    pub auth: KramAuth,
    /// The message lag the request was held to.
    pub lag: Duration,
}

/// A rejected KRAM request.
#[derive(Debug, thiserror::Error)]
pub enum KramError {
    /// The request's `dt` is not a strict RFC-3339 `date-time`.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// The request carries no signatures (keripy
    /// `MissingAuthAttachmentError`). Nothing authenticates it, so it is
    /// rejected outright like any event with zero verified signatures.
    #[error("KRAM request carries no signatures")]
    MissingSignatures,
    /// The request is not strictly newer than the host's cached request.
    #[error("KRAM request at {datetime} is not after the cached {cached}")]
    NotNewer {
        /// The request's datetime.
        datetime: UtcTimestamp,
        /// The cached datetime.
        cached: UtcTimestamp,
    },
    /// The host has not supplied the sender's accepted key state (keripy
    /// `MissingSenderKeyStateError`).
    #[error("KRAM sender key state is required")]
    MissingSenderState,
    /// The supplied key state belongs to another identifier.
    #[error("KRAM sender key state names another identifier")]
    SenderStateMismatch,
    /// The request is older than the message window allows.
    #[error("KRAM request at {datetime} is before the window opening at {earliest}")]
    TooOld {
        /// The request's datetime.
        datetime: UtcTimestamp,
        /// `now - drift - lag`: the sender's lag, or the long lag when the
        /// sender's key state was not supplied.
        earliest: UtcTimestamp,
    },
    /// The request is further in the future than drift allows.
    #[error("KRAM request at {datetime} is after the window closing at {latest}")]
    TooNew {
        /// The request's datetime.
        datetime: UtcTimestamp,
        /// `now + drift`.
        latest: UtcTimestamp,
    },
    /// The request falls outside its exchange transaction's window.
    #[error("KRAM request at {datetime} is outside the exchange from {started} to {closes}")]
    OutsideExchange {
        /// The request's datetime.
        datetime: UtcTimestamp,
        /// The transaction's start.
        started: UtcTimestamp,
        /// `started + exchange_lag`.
        closes: UtcTimestamp,
    },
    /// A window bound does not fit the instant range.
    #[error("KRAM window bound overflows")]
    WindowOverflow,
    /// The signatures do not satisfy the sender's current threshold.
    #[error(transparent)]
    Signatures(Rejection),
}

impl KramError {
    /// Classify a rejection for host escrow or terminal rejection. Only a
    /// timely, signed request waits: for the sender's key state, or for the
    /// rest of a multi-key sender's signatures.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::MissingSenderState => Disposition::Awaiting(EvidenceKind::KramSenderState),
            Self::Signatures(rejection) => rejection.disposition(),
            Self::Timestamp(_)
            | Self::MissingSignatures
            | Self::NotNewer { .. }
            | Self::SenderStateMismatch
            | Self::TooOld { .. }
            | Self::TooNew { .. }
            | Self::OutsideExchange { .. }
            | Self::WindowOverflow => Disposition::Terminal,
        }
    }
}

impl KramRequest<'_> {
    /// Judge the request at the host's `now` against `policy`, the sender's
    /// accepted current key state, and the datetime the host cached for
    /// this request's cache key. Checks run in keripy's order: datetime,
    /// attachments, monotonicity, key state, message window, exchange
    /// window, signatures. Without a key state the windows are still
    /// checked, at the long lag, before [`KramError::MissingSenderState`].
    ///
    /// # Errors
    ///
    /// The first failed check, as its [`KramError`] variant.
    pub fn judge(
        &self,
        policy: &KramPolicy,
        now: UtcTimestamp,
        sender_state: Option<&KeyState<'_>>,
        cached: Option<UtcTimestamp>,
    ) -> Result<KramAcceptance, KramError> {
        let datetime = UtcTimestamp::parse(self.datetime)?;
        if self.signatures.is_empty() {
            return Err(KramError::MissingSignatures);
        }
        if let Some(previous) = cached
            && datetime <= previous
        {
            return Err(KramError::NotNewer {
                datetime,
                cached: previous,
            });
        }
        let Some(state) = sender_state else {
            self.check_timely(policy, now, datetime, policy.lag(KramAuth::MultiKey))?;
            return Err(KramError::MissingSenderState);
        };
        if state.prefix() != self.sender {
            return Err(KramError::SenderStateMismatch);
        }
        let auth = match state.keys() {
            [_] => KramAuth::SingleKey,
            _ => KramAuth::MultiKey,
        };
        let lag = policy.lag(auth);
        self.check_timely(policy, now, datetime, lag)?;
        Authority::new(state.keys(), state.threshold())
            .verify(self.body, self.signatures)
            .map_err(KramError::Signatures)?;
        Ok(KramAcceptance {
            datetime,
            auth,
            lag,
        })
    }

    /// `now - drift - lag <= datetime <= now + drift`, then the exchange
    /// window if the request belongs to one.
    fn check_timely(
        &self,
        policy: &KramPolicy,
        now: UtcTimestamp,
        datetime: UtcTimestamp,
        lag: Duration,
    ) -> Result<(), KramError> {
        let drift = policy.windows().drift;
        let earliest =
            shift(now, drift, Shift::Back).and_then(|opening| shift(opening, lag, Shift::Back))?;
        let latest = shift(now, drift, Shift::Ahead)?;
        if datetime < earliest {
            return Err(KramError::TooOld { datetime, earliest });
        }
        if datetime > latest {
            return Err(KramError::TooNew { datetime, latest });
        }
        if let KramTransaction::Exchange { started } = self.transaction {
            let closes = shift(started, policy.windows().exchange_lag, Shift::Ahead)?;
            if datetime < started || datetime > closes {
                return Err(KramError::OutsideExchange {
                    datetime,
                    started,
                    closes,
                });
            }
        }
        Ok(())
    }
}

/// Which way [`shift`] moves an instant.
#[derive(Debug, Clone, Copy)]
enum Shift {
    Back,
    Ahead,
}

/// `instant ± by`, checked.
fn shift(instant: UtcTimestamp, by: Duration, direction: Shift) -> Result<UtcTimestamp, KramError> {
    let nanos = by.as_nanos();
    match direction {
        Shift::Back => instant.unix_nanos().checked_sub_unsigned(nanos),
        Shift::Ahead => instant.unix_nanos().checked_add_unsigned(nanos),
    }
    .map(UtcTimestamp::from_unix_nanos)
    .ok_or(KramError::WindowOverflow)
}
