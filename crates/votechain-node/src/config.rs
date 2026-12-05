//! KDL configuration for VoteChain nodes.

use kdl::{KdlDocument, KdlValue};
use std::fmt;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Node operating role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// Anyone may run; verify and serve directory lookups only.
    Public,
    /// Official election registrar / election authority.
    Authorized,
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Public => f.write_str("public"),
            Self::Authorized => f.write_str("authorized"),
        }
    }
}

impl NodeRole {
    fn parse(value: &str) -> Result<Self, ConfigError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "public" | "pn" => Ok(Self::Public),
            "authorized" | "an" | "registrar" => Ok(Self::Authorized),
            other => Err(ConfigError::InvalidRole(other.to_owned())),
        }
    }
}

/// Loaded node configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// Public or authorized.
    pub role: NodeRole,
    /// Election id string.
    pub election: String,
    /// State / shard id.
    pub state: String,
    /// Listen address.
    pub listen: String,
    /// Peer addresses.
    pub peers: Vec<String>,
}

/// Config load errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Filesystem error.
    #[error("read config: {0}")]
    Io(#[from] std::io::Error),
    /// KDL parse error.
    #[error("parse KDL: {0}")]
    Parse(String),
    /// Missing required field.
    #[error("missing field `{0}` in votechain config")]
    MissingField(&'static str),
    /// Invalid role string.
    #[error("invalid role `{0}` (expected public|authorized)")]
    InvalidRole(String),
}

impl NodeConfig {
    /// Load from a `.kdl` file.
    ///
    /// # Errors
    /// Returns I/O or parse errors.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)?;
        Self::parse(&text)
    }

    /// Parse KDL text.
    ///
    /// Expected shape:
    /// ```kdl
    /// votechain {
    ///   role "public"
    ///   election "2026-general"
    ///   state "TX"
    ///   listen "127.0.0.1:7740"
    ///   peers {
    ///     peer "127.0.0.1:7741"
    ///   }
    /// }
    /// ```
    ///
    /// # Errors
    /// Returns parse or validation errors.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let doc: KdlDocument = text
            .parse()
            .map_err(|e: kdl::KdlError| ConfigError::Parse(e.to_string()))?;
        let root = doc
            .get("votechain")
            .ok_or(ConfigError::MissingField("votechain"))?;
        let children = root
            .children()
            .ok_or(ConfigError::MissingField("votechain children"))?;

        let role = NodeRole::parse(&string_entry(children, "role")?)?;
        let election = string_entry(children, "election")?;
        let state = string_entry(children, "state")?;
        let listen = string_entry(children, "listen")?;

        let mut peers = Vec::new();
        if let Some(peers_node) = children.get("peers")
            && let Some(peer_children) = peers_node.children()
        {
            for node in peer_children.nodes() {
                if node.name().value() == "peer"
                    && let Some(v) = node.entries().first().map(kdl::KdlEntry::value)
                {
                    peers.push(value_to_string(v)?);
                }
            }
        }

        Ok(Self {
            role,
            election,
            state,
            listen,
            peers,
        })
    }
}

fn string_entry(children: &KdlDocument, name: &'static str) -> Result<String, ConfigError> {
    let node = children
        .get(name)
        .ok_or(ConfigError::MissingField(name))?;
    let value = node
        .entries()
        .first()
        .map(kdl::KdlEntry::value)
        .ok_or(ConfigError::MissingField(name))?;
    value_to_string(value)
}

fn value_to_string(value: &KdlValue) -> Result<String, ConfigError> {
    match value {
        KdlValue::String(s) => Ok(s.clone()),
        other => Err(ConfigError::Parse(format!(
            "expected string, got {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_public_config() {
        let text = r#"
votechain {
  role "public"
  election "2026-general"
  state "TX"
  listen "127.0.0.1:7740"
  peers {
    peer "127.0.0.1:7741"
  }
}
"#;
        let cfg = NodeConfig::parse(text).expect("parse");
        assert_eq!(cfg.role, NodeRole::Public);
        assert_eq!(cfg.election, "2026-general");
        assert_eq!(cfg.peers.len(), 1);
    }
}
