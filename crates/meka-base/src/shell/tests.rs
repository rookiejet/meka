use super::*;

/// One spelling per shell, and every other word refused in the same breath: a second spelling
/// accepted at one door would name a different session at another.
#[test]
fn every_shell_takes_one_spelling_and_refuses_the_rest() {
    for (shell, spelling) in [
        (SessionShell::Host, "host"),
        (SessionShell::Wsl, "wsl"),
        (SessionShell::Managed, "managed"),
    ] {
        assert_eq!(shell.name(), spelling);
        assert_eq!(
            spelling.parse::<SessionShell>().expect("the spelling"),
            shell
        );
        assert_eq!(String::from(shell), spelling);
        assert_eq!(shell.to_string(), spelling);
    }
    for refused in ["", "HOST", "Host", "powershell", "sh", "native"] {
        assert!(
            refused.parse::<SessionShell>().is_err(),
            "'{refused}' must not name a shell"
        );
    }
}

/// The native backend takes the three Linux backends' spellings and refuses the rest in the
/// same breath, including the Windows and FreeBSD words a shared file might carry.
#[test]
fn every_native_backend_takes_one_spelling_and_refuses_the_rest() {
    for (backend, spelling) in [
        (NativeBackend::Bubblewrap, "bubblewrap"),
        (NativeBackend::BubblewrapLandlock, "bubblewrap-landlock"),
        (NativeBackend::Landlock, "landlock"),
    ] {
        assert_eq!(backend.name(), spelling);
        assert_eq!(
            spelling.parse::<NativeBackend>().expect("the spelling"),
            backend
        );
        assert_eq!(String::from(backend), spelling);
        assert_eq!(backend.to_string(), spelling);
    }
    for refused in ["", "appcontainer", "restricted-token", "jailbroker", "none"] {
        assert!(
            refused.parse::<NativeBackend>().is_err(),
            "'{refused}' must not name a native backend"
        );
    }
}
