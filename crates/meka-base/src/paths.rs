//! Where Meka keeps things: the configuration and data directories, the file each holds, and the
//! `~` expansion every path setting goes through. A leaf, so any layer may ask without reaching
//! into `config`.

use std::path::{Path, PathBuf};

/// A directory in a WSL distribution. The guest path is POSIX text, not a Windows `PathBuf`, so
/// comparison and resolution cannot accidentally follow Win32 path rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDirectory {
    distribution: String,
    guest_path: String,
}

impl WslDirectory {
    /// The distribution the directory belongs to.
    pub fn distribution(&self) -> &str {
        &self.distribution
    }

    /// The exact POSIX path of the directory inside the distribution.
    pub fn guest_path(&self) -> &str {
        &self.guest_path
    }

    /// Recognize WSL aliases on Windows without consulting the UNC provider or starting a distro.
    /// An invalid path in either alias is an error, never a native path.
    pub fn from_run_directory(path: &Path) -> Result<Option<Self>, &'static str> {
        if !cfg!(windows) {
            return Ok(None);
        }
        Self::from_explorer_path(path)
    }

    fn from_explorer_path(path: &Path) -> Result<Option<Self>, &'static str> {
        // Recognize the ASCII namespace even if a later path component is not Unicode. A lossy
        // conversion is sufficient only for that test; it must never supply a guest path.
        let displayed = path.to_string_lossy();
        let separators = ['\\', '/'];
        let rest = displayed.trim_start_matches(separators);
        if displayed.len() - rest.len() < 2 {
            return Ok(None);
        }
        let mut components = rest.split(separators);
        let server = match components.next() {
            Some("?" | ".") => match components.next() {
                Some(namespace) if namespace.eq_ignore_ascii_case("unc") => components.next(),
                _ => None,
            },
            server => server,
        };
        if !server.is_some_and(|server| {
            server.eq_ignore_ascii_case("wsl.localhost") || server.eq_ignore_ascii_case("wsl$")
        }) {
            return Ok(None);
        }
        if path.to_str().is_none() || displayed.chars().any(char::is_control) {
            return Err("WSL paths must be Unicode and contain no control characters");
        }
        let distribution = components
            .next()
            .filter(|name| !matches!(*name, "" | "." | ".."))
            .ok_or("a WSL path must name a distribution")?;
        let components: Vec<_> = components.filter(|part| !part.is_empty()).collect();
        if components.is_empty() {
            return Err("a WSL path must name a directory below the distribution root");
        }
        if components.iter().any(|part| matches!(*part, "." | "..")) {
            return Err("WSL paths must not contain `.` or `..` components");
        }
        Ok(Some(Self {
            distribution: distribution.to_owned(),
            guest_path: format!("/{}", components.join("/")),
        }))
    }
}

impl std::fmt::Display for WslDirectory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            r"\\wsl.localhost\{}{}",
            self.distribution,
            self.guest_path.replace('/', "\\"),
        )
    }
}

/// Expand a leading `~` or `~/` in a user-supplied path to the home directory.
///
/// Returns `None` only when a tilde needs the home directory but it cannot be determined, which the
/// caller reports rather than silently treating `~` as a relative directory of that name.
///
/// Shared by the screen's `/cd` (and its path completer) and by `[skills] additional_directories`,
/// so a tilde means the same thing wherever a user types a path. Deliberately does *not* expand
/// `~user`: that needs a password-database lookup, and no config surface here accepts the form.
pub fn expand_user_path(target: &str) -> Option<PathBuf> {
    if target.is_empty() || target == "~" {
        dirs::home_dir()
    } else if let Some(rest) = target
        .strip_prefix('~')
        .and_then(|rest| rest.strip_prefix(std::path::is_separator))
    {
        // `is_separator`, not a literal `"~/"`. On Windows both `/` and `\` separate, and `~\` is
        // the spelling a user reaches for there because that is what PowerShell's own tilde
        // expansion produces. Matched on `~/` only, `~\projects` stays a literal relative
        // directory of that name.
        dirs::home_dir().map(|home| home.join(rest))
    } else {
        Some(PathBuf::from(target))
    }
}

/// Where an installation keeps things: its config directory (`config.toml`, `skills/`, the
/// instructions) and its data directory (`meka.db`). Either is absent when the platform names none
/// and no override was given.
///
/// The two paths as given and nothing derived from them: what is computed from a directory (a
/// canonical form, whether it exists) is computed where it is asked, since the data directory may
/// not exist when the process starts and exist a moment later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directories {
    config: Option<PathBuf>,
    data: Option<PathBuf>,
}

impl Directories {
    /// The directories as given.
    pub fn new(config: Option<PathBuf>, data: Option<PathBuf>) -> Self {
        Self { config, data }
    }

    /// `MEKA_CONFIG_DIR` and `MEKA_DATA_DIR`, else the platform's own: `dirs::config_dir()` and
    /// `dirs::data_dir()`, each joined with `meka`. Refuses a relative override, naming it.
    ///
    /// The overrides are used by tests for per-run isolation and by power users who want a
    /// non-standard location. They are the only reliable way to isolate state on macOS and Windows,
    /// where `dirs::config_dir()` doesn't honor `XDG_CONFIG_HOME`. `dirs::data_dir()` honors
    /// `XDG_DATA_HOME` on Linux, returns `~/Library/Application Support` on macOS, and `%APPDATA%`
    /// on Windows.
    ///
    /// A relative override fails closed, before anything reads either directory. Falling back to
    /// the platform directory would act on the real configuration and the real store, credentials
    /// and all, when the user asked for another place; resolving it against the working directory
    /// would give each launch directory its own store. Neither is what was meant, and for
    /// `MEKA_DATA_DIR` the reason is sharper: `meka.db` holds every provider credential.
    ///
    /// A platform with no directory gets no silent fallback either: writing the session store to a
    /// wrong-for-the-platform path is worse than asking the user to set `MEKA_DATA_DIR`, so the
    /// directory is absent and what needs it says so.
    pub fn from_environment() -> Result<Self, String> {
        Ok(Self::new(
            directory_of(
                "MEKA_CONFIG_DIR",
                std::env::var_os("MEKA_CONFIG_DIR"),
                dirs::config_dir,
            )?,
            directory_of(
                "MEKA_DATA_DIR",
                std::env::var_os("MEKA_DATA_DIR"),
                dirs::data_dir,
            )?,
        ))
    }

    /// The directory that contains `config.toml`, `skills/` and the instructions.
    pub fn config_dir(&self) -> Option<&Path> {
        self.config.as_deref()
    }

    /// The directory `meka.db` lives in.
    pub fn data_dir(&self) -> Option<&Path> {
        self.data.as_deref()
    }

    /// `config.toml`'s path, under [`Self::config_dir`].
    pub fn config_file(&self) -> Option<PathBuf> {
        self.config_dir().map(|dir| dir.join("config.toml"))
    }

    /// The skills directory Meka itself manages, under [`Self::config_dir`].
    pub fn skills_dir(&self) -> Option<PathBuf> {
        self.config_dir().map(|dir| dir.join("skills"))
    }

    /// The roots to scan, in precedence order: Meka's own first, then `additional_directories` as
    /// given.
    ///
    /// Meka's own root leads because it is the store the user curates *through Meka*, and because
    /// it is the only one anything writes to; a skill there should not be shadowed by a copy
    /// another client installed.
    pub fn skill_roots(&self, extra: &[PathBuf]) -> Vec<PathBuf> {
        self.skills_dir()
            .into_iter()
            .chain(extra.iter().cloned())
            .collect()
    }
}

/// What a directory override holds. An empty value reads as unset, as an empty `XDG_*` does: a
/// shell profile's `MEKA_CONFIG_DIR=` or a systemd unit that exports one blank asks for nothing.
enum Override {
    Unset,
    Absolute(PathBuf),
    Relative(PathBuf),
}

fn override_of(value: Option<std::ffi::OsString>) -> Override {
    match value {
        None => Override::Unset,
        Some(value) if value.is_empty() => Override::Unset,
        Some(value) => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                Override::Absolute(path)
            } else {
                Override::Relative(path)
            }
        }
    }
}

/// One directory of [`Directories::from_environment`]: `variable`'s absolute `value`, else
/// `platform`'s directory joined with `meka`; a relative value is refused.
fn directory_of(
    variable: &str,
    value: Option<std::ffi::OsString>,
    platform: fn() -> Option<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    match override_of(value) {
        Override::Absolute(path) => Ok(Some(path)),
        Override::Relative(path) => Err(format!(
            "`{variable}` must be an absolute path, not '{}'",
            path.display()
        )),
        Override::Unset => Ok(platform().map(|base| base.join("meka"))),
    }
}

#[cfg(test)]
mod tests;
