use crate::error::KeriError;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::borrow::ToOwned;

/// KERI configuration traits that constrain identifier behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigTrait {
    /// Establishment-only: no interaction events allowed.
    EstOnly,
    /// Do not delegate: identifier cannot delegate to others.
    DoNotDelegate,
    /// No backers: no witness or backer support.
    NoBackers,
    /// Registrar backers: use registrar backers instead of witnesses.
    RegistrarBackers,
    /// No registrar backers.
    NoRegistrarBackers,
    /// Delegate is delegator: the delegate prefix equals the delegator prefix.
    DelegateIsDelegator,
}

impl ConfigTrait {
    /// Returns the KERI code for this configuration trait.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EstOnly => "EO",
            Self::DoNotDelegate => "DND",
            Self::NoBackers => "NB",
            Self::RegistrarBackers => "RB",
            Self::NoRegistrarBackers => "NRB",
            Self::DelegateIsDelegator => "DID",
        }
    }

    /// Parses a `ConfigTrait` from its KERI code.
    ///
    /// # Errors
    ///
    /// Returns [`KeriError::UnknownConfigTrait`] if the code is not recognized.
    pub fn from_code(code: &str) -> Result<Self, KeriError> {
        match code {
            "EO" => Ok(Self::EstOnly),
            "DND" => Ok(Self::DoNotDelegate),
            "NB" => Ok(Self::NoBackers),
            "RB" => Ok(Self::RegistrarBackers),
            "NRB" => Ok(Self::NoRegistrarBackers),
            "DID" => Ok(Self::DelegateIsDelegator),
            _ => Err(KeriError::UnknownConfigTrait(code.to_owned())),
        }
    }

    /// Whether only an inception (`icp`/`dip`) may declare this trait.
    ///
    /// The KERI specification's configuration-traits table marks `EO`, `DND`
    /// and `DID` "Inception Only"; `RB` and `NRB` may also be declared by a
    /// rotation. `NB` is the name keripy's `TraitCodex` gives the
    /// no-registrar-backers trait on the KERI 2.00 wire ("Inception and
    /// Rotation in v2"), so it shares `NRB`'s placement.
    #[must_use]
    pub const fn is_inception_only(self) -> bool {
        matches!(
            self,
            Self::EstOnly | Self::DoNotDelegate | Self::DelegateIsDelegator
        )
    }

    /// Whether declaring this trait after `earlier` replaces it.
    ///
    /// The registrar-backer traits conflict: the specification enforces
    /// whichever of `RB` and `NRB` an identifier declared last. `NB` stands
    /// with `NRB` (see [`is_inception_only`](Self::is_inception_only)).
    #[must_use]
    pub const fn supersedes(self, earlier: Self) -> bool {
        matches!(
            (self, earlier),
            (
                Self::RegistrarBackers,
                Self::NoRegistrarBackers | Self::NoBackers
            ) | (
                Self::NoRegistrarBackers | Self::NoBackers,
                Self::RegistrarBackers
            )
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_VARIANTS: &[(ConfigTrait, &str)] = &[
        (ConfigTrait::EstOnly, "EO"),
        (ConfigTrait::DoNotDelegate, "DND"),
        (ConfigTrait::NoBackers, "NB"),
        (ConfigTrait::RegistrarBackers, "RB"),
        (ConfigTrait::NoRegistrarBackers, "NRB"),
        (ConfigTrait::DelegateIsDelegator, "DID"),
    ];

    #[test]
    fn config_trait_code_roundtrip() {
        for (variant, expected_code) in ALL_VARIANTS {
            assert_eq!(variant.code(), *expected_code);
            let parsed = ConfigTrait::from_code(expected_code).unwrap();
            assert_eq!(parsed, *variant);
        }
    }

    #[test]
    fn config_trait_from_code_valid() {
        assert_eq!(ConfigTrait::from_code("EO").unwrap(), ConfigTrait::EstOnly);
        assert_eq!(
            ConfigTrait::from_code("DND").unwrap(),
            ConfigTrait::DoNotDelegate
        );
        assert_eq!(
            ConfigTrait::from_code("NB").unwrap(),
            ConfigTrait::NoBackers
        );
    }

    /// KERI specification, configuration-traits table, "Inception Only".
    #[test]
    fn only_the_spec_inception_only_traits_are_barred_from_rotations() {
        let placement: [(ConfigTrait, bool); 6] = [
            (ConfigTrait::EstOnly, true),
            (ConfigTrait::DoNotDelegate, true),
            (ConfigTrait::DelegateIsDelegator, true),
            (ConfigTrait::RegistrarBackers, false),
            (ConfigTrait::NoRegistrarBackers, false),
            (ConfigTrait::NoBackers, false),
        ];
        for (declared, inception_only) in placement {
            assert_eq!(declared.is_inception_only(), inception_only, "{declared:?}");
        }
    }

    #[test]
    fn only_the_registrar_backer_traits_supersede_each_other() {
        let conflicts = [
            (
                ConfigTrait::RegistrarBackers,
                ConfigTrait::NoRegistrarBackers,
            ),
            (ConfigTrait::RegistrarBackers, ConfigTrait::NoBackers),
            (
                ConfigTrait::NoRegistrarBackers,
                ConfigTrait::RegistrarBackers,
            ),
            (ConfigTrait::NoBackers, ConfigTrait::RegistrarBackers),
        ];
        for (later, _) in ALL_VARIANTS {
            for (earlier, _) in ALL_VARIANTS {
                assert_eq!(
                    later.supersedes(*earlier),
                    conflicts.contains(&(*later, *earlier)),
                    "{later:?} after {earlier:?}"
                );
            }
        }
    }

    #[test]
    fn config_trait_from_code_invalid() {
        let err = ConfigTrait::from_code("XYZ").unwrap_err();
        assert!(matches!(err, KeriError::UnknownConfigTrait(ref s) if s == "XYZ"));
    }
}
