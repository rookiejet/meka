use super::*;

#[test]
fn wsl_explorer_aliases_keep_guest_path_case_and_punctuation() {
    let expected = WslDirectory {
        distribution: "Ubuntu 24.04".to_string(),
        guest_path: "/home/dev/Build Tools/Éxample".to_string(),
    };
    for path in [
        r"\\wsl.localhost\Ubuntu 24.04\home\dev\Build Tools\Éxample",
        r"\\WSL$\Ubuntu 24.04\home\dev\Build Tools\Éxample\",
        r"\\?\UNC\wsl.localhost\Ubuntu 24.04\home\dev\Build Tools\Éxample",
        "//wsl.localhost/Ubuntu 24.04/home/dev/Build Tools/Éxample",
    ] {
        assert_eq!(
            WslDirectory::from_explorer_path(Path::new(path)),
            Ok(Some(expected.clone())),
            "{path}"
        );
    }
    assert_eq!(
        expected.to_string(),
        r"\\wsl.localhost\Ubuntu 24.04\home\dev\Build Tools\Éxample"
    );
}

#[test]
fn invalid_wsl_roots_are_errors_not_native_paths() {
    for path in [
        r"\\wsl.localhost",
        r"\\wsl$\",
        r"\\wsl.localhost\Ubuntu",
        r"\\wsl$\Ubuntu\",
        r"\\wsl$\Ubuntu\home\..\etc",
        r"\\wsl.localhost\Ubuntu\home\.\dev",
        "\\\\wsl$\\Ubuntu\\embedded\0nul",
    ] {
        assert!(
            WslDirectory::from_explorer_path(Path::new(path)).is_err(),
            "{path}"
        );
    }
    for path in [
        r"C:\work",
        r".\wsl.localhost\Ubuntu",
        r"\\example.net\wsl$\Ubuntu\home",
        r"\\wsl.localhost.example.net\Ubuntu\home",
        r"\\?\C:\work",
    ] {
        assert_eq!(WslDirectory::from_explorer_path(Path::new(path)), Ok(None));
    }
}

#[cfg(windows)]
#[test]
fn a_non_unicode_guest_path_never_falls_back_to_native() {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};

    let units: Vec<_> = r"\\wsl$\Ubuntu\home\"
        .encode_utf16()
        .chain([0xd800])
        .collect();
    let path = PathBuf::from(OsString::from_wide(&units));
    assert!(WslDirectory::from_run_directory(&path).is_err());
}

/// A relative override is refused, and no directory is resolved from it meanwhile, neither the
/// platform's nor one under the working directory; an empty one is unset, and an absolute one
/// is taken as given.
#[test]
fn a_relative_directory_override_is_refused_and_resolves_to_nothing() {
    let absolute = std::env::temp_dir().join("meka-data-dir-test");
    let resolved =
        |value: std::ffi::OsString| directory_of("MEKA_DATA_DIR", Some(value), dirs::data_dir);

    let refused = resolved("relative/data".into()).expect_err("a relative override is refused");
    assert!(refused.contains("`MEKA_DATA_DIR`"), "{refused}");
    assert_eq!(
        resolved("".into()).expect("an empty override is no override"),
        dirs::data_dir().map(|base| base.join("meka")),
        "an empty one is unset"
    );
    assert_eq!(
        resolved(absolute.clone().into_os_string()).expect("an absolute override is honored"),
        Some(absolute),
        "and an absolute one is used verbatim"
    );
}
