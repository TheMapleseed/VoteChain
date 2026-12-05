//! KDL configuration for VoteChain nodes.

use kdl::{KdlDocument, KdlValue};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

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
    role: NodeRole,
    election: String,
    state: String,
    listen: String,
    peers: Vec<String>,
    data_dir: PathBuf,
    quorum: usize,
    node_id: String,
    /// Cleared after key material is loaded into `AnKeypair`.
    an_secret_hex: Option<String>,
    trusted_ans: Vec<(String, String)>,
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
        let data_dir = PathBuf::from(string_entry(children, "data_dir")?);
        let node_id = string_entry(children, "node_id")?;
        let quorum = usize::try_from(optional_u64(children, "quorum")?.unwrap_or(1))
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        let an_secret_hex = optional_string(children, "an_secret_hex")?;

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

        let mut trusted_ans = Vec::new();
        if let Some(trust_node) = children.get("trusted_ans")
            && let Some(trust_children) = trust_node.children()
        {
            for node in trust_children.nodes() {
                if node.name().value() == "an" {
                    let id = node
                        .entries()
                        .first()
                        .map(kdl::KdlEntry::value)
                        .ok_or(ConfigError::MissingField("trusted_ans.an id"))?;
                    let pk = node
                        .entries()
                        .get(1)
                        .map(kdl::KdlEntry::value)
                        .ok_or(ConfigError::MissingField("trusted_ans.an pubkey"))?;
                    trusted_ans.push((value_to_string(id)?, value_to_string(pk)?));
                }
            }
        }

        Ok(Self {
            role,
            election,
            state,
            listen,
            peers,
            data_dir,
            quorum,
            node_id,
            an_secret_hex,
            trusted_ans,
        })
    }

    /// Operating role.
    #[must_use]
    pub const fn role(&self) -> NodeRole {
        self.role
    }

    /// Override role (CLI flag).
    pub fn set_role(&mut self, role: NodeRole) {
        self.role = role;
    }

    /// Election id string.
    #[must_use]
    pub fn election(&self) -> &str {
        &self.election
    }

    /// State / shard id.
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Listen address.
    #[must_use]
    pub fn listen(&self) -> &str {
        &self.listen
    }

    /// Peer addresses.
    #[must_use]
    pub fn peers(&self) -> &[String] {
        &self.peers
    }

    /// On-disk data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// AN signature quorum threshold.
    #[must_use]
    pub const fn quorum(&self) -> usize {
        self.quorum
    }

    /// Local node id.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Optional hex signing seed (present only until [`Self::clear_an_secret`]).
    #[must_use]
    pub(crate) fn an_secret_hex(&self) -> Option<&str> {
        self.an_secret_hex.as_deref()
    }

    /// Trusted AN verifying keys: (node_id, pubkey hex).
    #[must_use]
    pub fn trusted_ans(&self) -> &[(String, String)] {
        &self.trusted_ans
    }

    /// Zeroize and drop any in-memory hex signing seed.
    pub(crate) fn clear_an_secret(&mut self) {
        if let Some(ref mut secret) = self.an_secret_hex {
            secret.zeroize();
        }
        self.an_secret_hex = None;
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

fn optional_string(children: &KdlDocument, name: &str) -> Result<Option<String>, ConfigError> {
    let Some(node) = children.get(name) else {
        return Ok(None);
    };
    let value = node
        .entries()
        .first()
        .map(kdl::KdlEntry::value)
        .ok_or(ConfigError::MissingField("optional string value"))?;
    Ok(Some(value_to_string(value)?))
}

fn optional_u64(children: &KdlDocument, name: &str) -> Result<Option<u64>, ConfigError> {
    let Some(node) = children.get(name) else {
        return Ok(None);
    };
    let value = node
        .entries()
        .first()
        .map(kdl::KdlEntry::value)
        .ok_or(ConfigError::MissingField("optional u64 value"))?;
    match value {
        KdlValue::Integer(i) => {
            let v = i64::try_from(*i).map_err(|e| ConfigError::Parse(e.to_string()))?;
            u64::try_from(v).map(Some).map_err(|e| ConfigError::Parse(e.to_string()))
        }
        KdlValue::String(s) => s
            .parse::<u64>()
            .map(Some)
            .map_err(|e| ConfigError::Parse(e.to_string())),
        other => Err(ConfigError::Parse(format!("expected integer, got {other:?}"))),
    }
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
    fn parses_extended_config() {
        let text = r#"
votechain {
  role "authorized"
  election "2026-general"
  state "TX"
  listen "127.0.0.1:7741"
  data_dir "data/authorized"
  node_id "an-1"
  quorum 1
  peers {
    peer "127.0.0.1:7740"
  }
  trusted_ans {
    an "an-1" "aa"
  }
}
"#;
        let cfg = NodeConfig::parse(text).expect("parse");
        assert_eq!(cfg.role(), NodeRole::Authorized);
        assert_eq!(cfg.quorum(), 1);
        assert_eq!(cfg.node_id(), "an-1");
        assert_eq!(cfg.trusted_ans().len(), 1);
    }
}
