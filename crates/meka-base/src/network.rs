//! What a confined command and the in-process web tool may reach on the network, as
//! `[permissions].network` and `agent_spawn`'s `network` spell it: the host's network, other
//! machines alone (`remote`), or none.
//!
//! Meka itself holds every value for `web_fetch`, which runs in the Meka process where no sandbox
//! reaches: withheld under `none`, and under `remote` refusing this machine's own addresses. A
//! command holds what its backend can: `none` under Bubblewrap, Landlock and `sandbox-exec`, and a
//! value a backend cannot hold as such runs as the next narrower one it can, which the startup
//! warning says (`sandbox::held_network`). An MCP server is a separate process outside the sandbox,
//! so the setting never reaches it: a worker that must not reach the network is also given no
//! server that can.
//!
//! The setting the configuration names, and the wire the managed subshell speaks, both carry this
//! type, so it sits below both of them: `config` (rank 16) and `subshell` (rank 17) in the
//! layering test's table both name it downward, which neither could do for a type defined in the
//! other. It is a leaf: nothing here names a module above it.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Network {
    Host,
    None,
    Remote,
}

impl Network {
    /// Every setting, in the order the names sort.
    pub const ALL: [Network; 3] = [Self::Host, Self::None, Self::Remote];
    /// Every setting from the widest to the narrowest: the one order [`Self::narrowest`] and a
    /// sub-agent's refusal of a wider ask go by.
    pub const LADDER: [Network; 3] = [Self::Host, Self::Remote, Self::None];

    /// The one spelling `[permissions].network` and `agent_spawn`'s `network` take.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::None => "none",
            Self::Remote => "remote",
        }
    }

    /// How far down [`Self::LADDER`] a setting sits.
    fn rung(self) -> usize {
        Self::LADDER
            .iter()
            .position(|value| *value == self)
            .unwrap_or(Self::LADDER.len())
    }

    /// The narrower of two settings: what a sub-agent holds under its parent, and what a replayed
    /// spec holds under the parent's setting now.
    pub fn narrowest(self, other: Network) -> Network {
        if self.rung() >= other.rung() {
            self
        } else {
            other
        }
    }

    /// The names, joined for a refusal that lists what would have been accepted.
    pub(crate) fn supported() -> String {
        Self::ALL
            .iter()
            .map(|network| network.name())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl std::str::FromStr for Network {
    type Err = String;

    /// Refuses with the names that would have been accepted.
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|network| network.name() == value)
            .ok_or_else(|| {
                format!(
                    "'{value}' is not a network setting. Supported: {}",
                    Self::supported()
                )
            })
    }
}

impl TryFrom<String> for Network {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<Network> for String {
    fn from(network: Network) -> Self {
        network.name().to_string()
    }
}
