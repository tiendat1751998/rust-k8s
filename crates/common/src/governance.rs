//! Typed workspace governance mode (`solo_devops` vs `team_four_eyes`) controlling 4-Eyes approval enforcement.

#![forbid(unsafe_code)]

use core::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Workspace approval governance mode.
///
/// Defaults to [`Self::TeamFourEyes`] (fail-closed 2-Admin non-self-approval).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceMode {
    SoloDevops,
    #[default]
    TeamFourEyes,
}

impl GovernanceMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoloDevops => "solo_devops",
            Self::TeamFourEyes => "team_four_eyes",
        }
    }

    pub const fn requires_four_eyes(self) -> bool {
        matches!(self, Self::TeamFourEyes)
    }
}

impl fmt::Display for GovernanceMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GovernanceMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "solo_devops" => Ok(Self::SoloDevops),
            "team_four_eyes" => Ok(Self::TeamFourEyes),
            other => Err(DomainError::InvalidInput(format!(
                "invalid governance_mode '{other}' (expected solo_devops or team_four_eyes)"
            ))),
        }
    }
}

impl TryFrom<&str> for GovernanceMode {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn governance_mode_defaults_to_team_four_eyes_and_roundtrips() {
        assert_eq!(GovernanceMode::default(), GovernanceMode::TeamFourEyes);
        assert!(GovernanceMode::TeamFourEyes.requires_four_eyes());
        assert!(!GovernanceMode::SoloDevops.requires_four_eyes());

        for (variant, wire) in [
            (GovernanceMode::SoloDevops, "solo_devops"),
            (GovernanceMode::TeamFourEyes, "team_four_eyes"),
        ] {
            assert_eq!(variant.as_str(), wire);
            assert_eq!(variant.to_string(), wire);
            assert_eq!(wire.parse::<GovernanceMode>().unwrap(), variant);
            assert_eq!(GovernanceMode::try_from(wire).unwrap(), variant);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{wire}\"")
            );
            assert_eq!(
                serde_json::from_str::<GovernanceMode>(&format!("\"{wire}\"")).unwrap(),
                variant
            );
        }

        for bad in ["", "solo", "four_eyes", "TEAM_FOUR_EYES", "admin"] {
            assert!(bad.parse::<GovernanceMode>().is_err(), "bad mode: {bad}");
            assert!(
                serde_json::from_str::<GovernanceMode>(&format!("\"{bad}\"")).is_err(),
                "bad json mode: {bad}"
            );
        }
    }
}
