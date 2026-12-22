#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::vec::Vec;

use crate::config::ConfigTrait;

/// The KERI protocol and CESR genus version a message is serialized in.
///
/// The version string naming it sits inside the bytes a SAID commits to, so
/// two events that differ only here are different events. `Keri10` is the
/// 17-byte `KERI10JSON…_` frame; `Keri20` is the 19-byte `KERICAACAA…` frame
/// (protocol 2.00, genus 2.00).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProtocolGenusVersion {
    /// KERI 1.0 over CESR genus 1.0.
    #[default]
    Keri10,
    /// KERI 2.00 over CESR genus 2.00.
    Keri20,
}

/// The version-dependent part of a rotation (`rot`, `drt`): KERI 2.00 adds
/// configuration traits (`c`, keripy `Fields[KERI][Vrsn_2_0][rot]`), which
/// a KERI 1.0 rotation cannot carry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum RotationRevision {
    /// KERI 1.0: no configuration traits.
    #[default]
    Keri10,
    /// KERI 2.00, with its configuration traits (`c`).
    Keri20 {
        /// Configuration traits, in wire order.
        config: Vec<ConfigTrait>,
    },
}

impl RotationRevision {
    /// The protocol version this revision serializes in.
    #[must_use]
    pub const fn protocol(&self) -> ProtocolGenusVersion {
        match self {
            Self::Keri10 => ProtocolGenusVersion::Keri10,
            Self::Keri20 { .. } => ProtocolGenusVersion::Keri20,
        }
    }

    /// The configuration traits; always empty for KERI 1.0.
    #[must_use]
    pub fn config(&self) -> &[ConfigTrait] {
        match self {
            Self::Keri10 => &[],
            Self::Keri20 { config } => config,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn rotation_revision_reports_protocol_and_config() {
        assert_eq!(
            RotationRevision::Keri10.protocol(),
            ProtocolGenusVersion::Keri10
        );
        assert_eq!(RotationRevision::Keri10.config(), &[]);
        let revision = RotationRevision::Keri20 {
            config: vec![ConfigTrait::EstOnly],
        };
        assert_eq!(revision.protocol(), ProtocolGenusVersion::Keri20);
        assert_eq!(revision.config(), &[ConfigTrait::EstOnly]);
        assert_eq!(
            ProtocolGenusVersion::default(),
            ProtocolGenusVersion::Keri10
        );
    }
}
