//! Which shell a session runs its commands on, and the backend a native WSL shell runs under.
//!
//! Both value types sit below the layers that name them: the configuration reads its default
//! and its `[shell.wsl]` pin from these, the store's row reader parses a session's recorded
//! shell here, the subshell wire carries the backend in this spelling, and every surface
//! above names the same ones. Below the wire the guest needs the backend's name and nothing
//! more, so neither type reaches up into [`crate::config`] for it.

/// Which shell a session runs its commands on, named at its start and recorded on its row.
///
/// `host` is this process's own shell (PowerShell on a Windows host, `sh` elsewhere). `wsl`
/// is a native shell inside the configured WSL distribution, confined there as a native
/// Linux host confines its shell: the whole filesystem readable unless reads are confined,
/// writes only beneath the workspace roots, under one of the Linux sandbox backends.
/// `managed` is the bounded WSL runner scope: only the granted directories exist inside it,
/// at `/workspace` and its siblings.
///
/// The wire spelling is [`Self::name`], which the file, the flag and a session row all take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SessionShell {
    #[default]
    Host,
    Wsl,
    Managed,
}

impl SessionShell {
    /// Every shell a user may name, in the order the names sort.
    pub const ALL: [SessionShell; 3] = [Self::Host, Self::Managed, Self::Wsl];

    /// The one spelling of this shell.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Wsl => "wsl",
            Self::Managed => "managed",
        }
    }

    /// Whether this shell runs inside WSL: the native shell or the bounded runner scope.
    pub const fn is_wsl(self) -> bool {
        matches!(self, Self::Wsl | Self::Managed)
    }

    /// The names, joined for a refusal that lists what would have been accepted.
    pub(crate) fn supported() -> String {
        Self::ALL
            .iter()
            .map(|shell| shell.name())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for SessionShell {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl std::str::FromStr for SessionShell {
    type Err = String;

    /// Refuses with the names that would have been accepted.
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|shell| shell.name() == value)
            .ok_or_else(|| format!("'{value}' is not a shell. Supported: {}", Self::supported()))
    }
}

impl TryFrom<String> for SessionShell {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<SessionShell> for String {
    fn from(shell: SessionShell) -> Self {
        shell.name().to_string()
    }
}

impl serde::Serialize for SessionShell {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// The sandbox backend a native WSL shell runs under inside the distribution: one of the
/// three Linux backends a native Linux host offers. The wire carries this spelling, and
/// [`crate::config`] maps it to its own [`crate::config::SandboxBackend`] where the two meet,
/// so the guest reads the pin's name without naming the configuration above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum NativeBackend {
    Bubblewrap,
    BubblewrapLandlock,
    Landlock,
}

impl NativeBackend {
    /// Every backend a native WSL shell may name, in the order the names sort.
    pub const ALL: [NativeBackend; 3] =
        [Self::Bubblewrap, Self::BubblewrapLandlock, Self::Landlock];

    /// The one spelling of this backend: the same word [`crate::config::SandboxBackend`] takes
    /// for it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bubblewrap => "bubblewrap",
            Self::BubblewrapLandlock => "bubblewrap-landlock",
            Self::Landlock => "landlock",
        }
    }

    /// The names, joined for a refusal that lists what would have been accepted.
    pub(crate) fn supported() -> String {
        Self::ALL
            .iter()
            .map(|backend| backend.name())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for NativeBackend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl std::str::FromStr for NativeBackend {
    type Err = String;

    /// Refuses with the names that would have been accepted.
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|backend| backend.name() == value)
            .ok_or_else(|| {
                format!(
                    "'{value}' is not a sandbox backend. Supported: {}",
                    Self::supported()
                )
            })
    }
}

impl TryFrom<String> for NativeBackend {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<NativeBackend> for String {
    fn from(backend: NativeBackend) -> Self {
        backend.name().to_string()
    }
}

impl serde::Serialize for NativeBackend {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

#[cfg(test)]
mod tests;
