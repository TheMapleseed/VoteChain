//! Candidate identifiers (UUIDv7) and ballot options.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

use crate::CoreError;

/// Contest / race grouping identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContestId(String);

impl ContestId {
    /// Construct from a non-empty string.
    ///
    /// # Errors
    /// Returns [`CoreError::EmptyIdentifier`] when empty.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(CoreError::EmptyIdentifier);
        }
        Ok(Self(value))
    }

    /// Borrow the inner string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// UUIDv7 candidate (ballot-option) identifier — `cuid` in the proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CandidateId(Uuid);

impl CandidateId {
    /// Create a new UUIDv7 candidate id.
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse a UUID string and require version 7.
    ///
    /// # Errors
    /// Returns an error when the string is not a UUID or not version 7.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        let uuid = Uuid::parse_str(value).map_err(|e| CoreError::InvalidUuid(e.to_string()))?;
        Self::from_uuid(uuid)
    }

    /// Wrap an existing UUID if it is version 7.
    ///
    /// # Errors
    /// Returns [`CoreError::NotUuidV7`] when the UUID is not v7.
    pub fn from_uuid(uuid: Uuid) -> Result<Self, CoreError> {
        if uuid.get_version_num() != 7 {
            return Err(CoreError::NotUuidV7);
        }
        Ok(Self(uuid))
    }

    /// The underlying UUID.
    #[must_use]
    pub const fn uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for CandidateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A ballot option published in the on-chain election contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// UUIDv7 primary key for tallies and receipts.
    pub id: CandidateId,
    /// Human-readable name (UI + paper receipt).
    pub name: String,
    /// Contest / race this option belongs to.
    pub contest: ContestId,
}

impl Candidate {
    /// Build a candidate row.
    ///
    /// # Errors
    /// Returns an error when `name` is empty.
    pub fn new(
        id: CandidateId,
        name: impl Into<String>,
        contest: ContestId,
    ) -> Result<Self, CoreError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(CoreError::EmptyIdentifier);
        }
        Ok(Self { id, name, contest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_id_is_uuid_v7() {
        let id = CandidateId::generate();
        assert_eq!(id.uuid().get_version_num(), 7);
        let parsed = CandidateId::parse(&id.to_string()).expect("parse");
        assert_eq!(parsed, id);
    }

    #[test]
    fn rejects_non_v7() {
        let v4 = Uuid::nil();
        assert!(matches!(
            CandidateId::from_uuid(v4),
            Err(CoreError::NotUuidV7)
        ));
    }
}
