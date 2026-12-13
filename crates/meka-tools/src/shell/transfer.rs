//! Host-side staging and publication for managed WSL scratch workspaces and exports.

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

use super::{
    subshell::{
        ExportPlan, PlannedSource, SUBSHELL_EXPORT, export_identity_remedy, subshell_error,
    },
    *,
};

#[cfg(windows)]
pub(super) fn stage_baseline(
    manifest: &meka_base::subshell::ManifestOnly,
) -> std::result::Result<
    std::collections::HashMap<String, meka_base::subshell::BaselineEntry>,
    String,
> {
    let mut baseline = std::collections::HashMap::new();
    if !manifest.roots.is_empty() {
        return Err("the stage response names a source root".to_string());
    }
    for entry in &manifest.entries {
        if entry.directory {
            // The runner records the directories it created so a host can rebuild the tree, but a
            // snapshot baseline holds only the files a later export back over the source compares.
            continue;
        }
        if entry.root != 0 {
            return Err(format!(
                "the stage response names the unknown source {}",
                entry.root
            ));
        }
        let digest = entry.parsed_digest().ok_or_else(|| {
            format!(
                "the stage response holds an invalid digest for {:?}",
                entry.path
            )
        })?;
        let previous = baseline.insert(entry.path.clone(), meka_base::subshell::BaselineEntry {
            len: entry.len,
            modified: entry.modified(),
            digest,
        });
        if previous.is_some() {
            return Err(format!("the stage response names {:?} twice", entry.path));
        }
    }
    Ok(baseline)
}

/// The identity of one volume object: the volume serial and the 128-bit file id Windows reports
/// for it. Two names that resolve to one identity are one object; a name that resolves to another
/// is a swap, and nothing the export publishes writes through one.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileIdentity {
    volume: u64,
    id: [u8; 16],
}

/// The identity behind one open handle.
#[cfg(windows)]
pub(super) fn file_identity(
    handle: std::os::windows::io::RawHandle,
) -> std::io::Result<FileIdentity> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };

    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and the output buffer is a whole FILE_ID_INFO, the size passed.
    let reported = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if reported == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(FileIdentity {
        volume: info.VolumeSerialNumber,
        id: info.FileId.Identifier,
    })
}

/// How many names an open object has. A file another name can change is refused by the walks,
/// since a fence on one name cannot bind a write that arrives through the other.
#[cfg(windows)]
pub(super) fn file_link_count(file: &std::fs::File) -> std::io::Result<u32> {
    use std::os::windows::io::AsRawHandle as _;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };

    let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and the output buffer is one FILE_STANDARD_INFO, the size passed.
    let reported = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if reported == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.NumberOfLinks)
}

/// A destination directory pinned by an open handle that denies its deletion and rename for as
/// long as it is held. Everything the commit does to the directory's names is relative to this
/// handle, so a path that changes under the export cannot redirect the publication.
#[cfg(windows)]
pub(super) struct PinnedDirectory {
    handle: std::os::windows::io::OwnedHandle,
    path: std::path::PathBuf,
    /// The identity the directory had when it was pinned.
    identity: FileIdentity,
}

#[cfg(windows)]
impl PinnedDirectory {
    /// Pin the directory `path` names, refusing one that is not the object `expected` saw when
    /// that identity is given. The handle is opened without delete sharing, so nothing can delete
    /// or rename the pinned directory until the commit is done with it.
    pub(super) fn pin(
        path: &std::path::Path,
        expected: Option<FileIdentity>,
    ) -> std::result::Result<Self, String> {
        use std::os::windows::{ffi::OsStrExt as _, io::AsRawHandle as _};

        use windows_sys::Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE},
            Storage::FileSystem::{
                CreateFileW, DELETE, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
                FILE_SHARE_WRITE, OPEN_EXISTING,
            },
        };

        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>();
        // SAFETY: the name is NUL-terminated and the handle is closed by the OwnedHandle below.
        // The delete and add rights are what a handle-relative rename publishes through this
        // handle; without them the rename is refused at the API door.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | FILE_ADD_FILE | DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if raw == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let error = std::io::Error::last_os_error();
            return Err(format!(
                "cannot pin the destination directory {}: {error}",
                path.display()
            ));
        }
        // SAFETY: the handle was just opened by this call and nothing else owns it.
        let handle = unsafe {
            use std::os::windows::io::FromRawHandle as _;

            std::os::windows::io::OwnedHandle::from_raw_handle(raw.cast())
        };
        let identity = file_identity(handle.as_raw_handle())
            .map_err(|error| format!("cannot identify {}: {error}", path.display()))?;
        if expected.is_some_and(|expected| expected != identity) {
            return Err(format!(
                "{} is no longer the directory the export admitted; it changed under the export",
                path.display()
            ));
        }
        Ok(Self {
            handle,
            path: path.to_path_buf(),
            identity,
        })
    }

    /// Refuse when the name the pin was taken on no longer resolves to the pinned directory. The
    /// publication runs against the handle either way; this is what says the tree around it did
    /// not change under the export. The check reads the name without the delete access a rename
    /// would need, so it never weakens the pin's own protection.
    fn still_pins_its_name(&self) -> std::result::Result<(), String> {
        use std::os::windows::{
            ffi::OsStrExt as _,
            io::{AsRawHandle as _, FromRawHandle as _},
        };

        use windows_sys::Win32::{
            Foundation::GENERIC_READ,
            Storage::FileSystem::{
                CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
                FILE_SHARE_WRITE, OPEN_EXISTING,
            },
        };

        let wide = self
            .path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>();
        // SAFETY: the name is NUL-terminated and the handle is closed by the OwnedHandle below.
        // The share includes delete only because the pin itself holds delete access; the pin
        // stays what denies everyone else.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if raw == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(format!(
                "{} cannot be read back to verify the pinned directory; the export refuses to \
                 publish under a name it cannot verify",
                self.path.display()
            ));
        }
        // SAFETY: the handle was just opened by this call and nothing else owns it.
        let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw.cast()) };
        match file_identity(handle.as_raw_handle()) {
            Ok(identity) if identity == self.identity => Ok(()),
            Ok(_) => Err(format!(
                "{} is no longer the directory the export admitted; it changed under the export",
                self.path.display()
            )),
            Err(error) => Err(format!(
                "{} cannot be identified to verify the pinned directory: {error}",
                self.path.display()
            )),
        }
    }

    fn raw(&self) -> std::os::windows::io::RawHandle {
        use std::os::windows::io::AsRawHandle as _;

        self.handle.as_raw_handle()
    }
}

/// A temporary sibling the export owns until it is published or dropped. It is created
/// exclusively in the destination that will hold it, so it takes that directory's ACL; it is
/// bound by identity to the bytes the export wrote; and it is published by a no-replace rename
/// relative to the pinned parent directory, never by a path that could have been swapped. What
/// cleanup removes is the identity it holds, never a name that could meanwhile name something
/// else.
#[cfg(windows)]
pub(super) struct ExportTemp {
    path: std::path::PathBuf,
    identity: FileIdentity,
    /// The digest of the bytes this temporary holds, checked again before it is published.
    digest: [u8; 32],
    written: u64,
    published: bool,
}

#[cfg(windows)]
impl ExportTemp {
    /// Create the empty temporary sibling a writer fills, in the parent directory of `target`.
    /// The caller keeps both halves: the guard removes the file unless it is published, and the
    /// writer is where the bytes go. The staged identity and digest bind the publication to these
    /// bytes.
    fn create_writer(
        target: &std::path::Path,
    ) -> std::result::Result<(Self, std::fs::File), String> {
        use std::os::windows::io::AsRawHandle as _;

        let parent = target
            .parent()
            .ok_or_else(|| format!("{} has no parent directory", target.display()))?;
        let path = parent.join(format!(".meka-export-{}", uuid::Uuid::new_v4().simple()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let writer = options
            .open(&path)
            .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
        let identity = file_identity(writer.as_raw_handle())
            .map_err(|error| format!("cannot identify {}: {error}", path.display()))?;
        Ok((
            Self {
                path,
                identity,
                digest: [0; 32],
                written: 0,
                published: false,
            },
            writer,
        ))
    }

    /// Record what the writer held, after its last byte: the length and digest the publication
    /// must still find when it opens the file again.
    fn sealed(&mut self, written: u64, digest: [u8; 32]) {
        self.written = written;
        self.digest = digest;
    }

    fn published(mut self) {
        self.published = true;
    }
}

#[cfg(windows)]
impl Drop for ExportTemp {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        // The identity-bound cleanup: what is removed is the object the export created, checked
        // on the same handle the deletion runs through, never a name that meanwhile came to name
        // something else.
        remove_staged(&self.path, self.identity);
    }
}

/// Publish one sealed temporary into `target`, only when `target` does not exist.
///
/// The temporary is reopened by name and must still be the object the export wrote: the identity
/// it was created with, and the length and digest its writer sealed. The destination is the
/// pinned parent handle the rename is relative to, so a path swapped under the export cannot
/// redirect the publication. The rename is `FILE_RENAME_INFORMATION` through the kernel with that
/// root handle and no replace flag: an entry created in any gap is a failure, never something the
/// export replaces. There is no replacement path: the export contract is a fresh name, and
/// "replace the file that was here" is refused when the plan is made rather than attempted here.
#[cfg(windows)]
pub(super) fn publish_export_temp(
    temporary: ExportTemp,
    target: &std::path::Path,
    parent: PinnedDirectory,
) -> std::result::Result<u64, String> {
    use std::os::windows::io::AsRawHandle as _;

    let name = target
        .file_name()
        .ok_or_else(|| format!("{} has no file name to publish it under", target.display()))?;
    let staged = open_staged(&temporary.path)
        .map_err(|error| format!("cannot reopen {}: {error}", temporary.path.display()))?;
    if file_identity(staged.as_raw_handle())
        .map_err(|error| format!("cannot identify {}: {error}", temporary.path.display()))?
        != temporary.identity
    {
        return Err(format!(
            "{} is no longer the file the export wrote; nothing is published through a name that \
             changed",
            temporary.path.display()
        ));
    }
    let (len, digest) = digest_staged(&staged)
        .map_err(|error| format!("cannot read {}: {error}", temporary.path.display()))?;
    if len != temporary.written || digest != temporary.digest {
        return Err(format!(
            "{} no longer holds the bytes the export wrote to it; nothing is published from it",
            temporary.path.display()
        ));
    }
    parent.still_pins_its_name()?;
    rename_relative_no_replace(staged.as_raw_handle(), parent.raw(), name).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} appeared at the destination while the export was staging it; nothing was \
                 replaced",
                target.display()
            )
        } else {
            format!(
                "cannot create {}: {error}; nothing was replaced",
                target.display()
            )
        }
    })?;
    drop(parent);
    let written = temporary.written;
    temporary.published();
    Ok(written)
}

/// Reopen a staged temporary for the commit: the handle the identity is checked on and the rename
/// runs through, opened without write or delete sharing so nothing changes the file between the
/// check and the publish.
#[cfg(windows)]
pub(super) fn open_staged(
    path: &std::path::Path,
) -> std::io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::{ffi::OsStrExt as _, io::FromRawHandle as _};

    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, DELETE, FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
        },
    };

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();
    // SAFETY: the name is NUL-terminated; a successful call returns an unowned handle this
    // function takes at once.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the handle was just opened by this call and nothing else owns it.
    Ok(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw.cast()) })
}

/// The length and SHA-256 of one staged file, read whole from its open handle.
#[cfg(windows)]
pub(super) fn digest_staged(
    staged: &std::os::windows::io::OwnedHandle,
) -> std::io::Result<(u64, [u8; 32])> {
    use std::io::Read as _;

    use sha2::Digest as _;

    let mut file = std::fs::File::from(staged.try_clone()?);
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * meka_base::text::KIB];
    let mut len = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
        len = len.saturating_add(read as u64);
    }
    Ok((len, hasher.finalize().into()))
}

/// Rename the open file to `name` beneath the pinned `parent`, only when that name does not
/// exist. `NtSetInformationFile` with `FILE_RENAME_INFORMATION` is the interface that takes a
/// root directory handle: the rename is relative to the pinned directory and cannot be redirected
/// by a path that changed under the export. `ReplaceIfExists` stays false, so a name that exists
/// fails the call rather than being taken. The commit is where this was checked on real NTFS:
/// `SetFileInformationByHandle` refuses the root-handle form outright (`ERROR_INVALID_PARAMETER`
/// for both `FileRenameInfo` and `FileRenameInfoEx`), so the commit speaks the kernel interface
/// that carries the root, and there is no pathname rename to fall back to.
#[cfg(windows)]
pub(super) fn rename_relative_no_replace(
    file: std::os::windows::io::RawHandle,
    parent: std::os::windows::io::RawHandle,
    name: &std::ffi::OsStr,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;

    /// The kernel's `FILE_RENAME_INFORMATION` class number.
    const FILE_RENAME_INFORMATION: u32 = 10;
    /// `STATUS_OBJECT_NAME_COLLISION`: the name is taken and nothing replaces it.
    const NAME_COLLISION: i32 = 0xC000_0035u32 as i32;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationFile(
            file: *mut core::ffi::c_void,
            status: *mut [u8; 16],
            info: *const core::ffi::c_void,
            length: u32,
            class: u32,
        ) -> i32;
    }

    let units = name.encode_wide().collect::<Vec<u16>>();
    let name_bytes = u32::try_from(units.len() * 2).unwrap_or(u32::MAX);
    // FILE_RENAME_INFORMATION: the flags union (zero: never replace), the root handle, the
    // name's byte length, then the name itself. The name is not NUL-terminated; its length
    // travels with it.
    let mut buffer = Vec::with_capacity(24 + name_bytes as usize);
    buffer.extend_from_slice(&0u32.to_ne_bytes());
    buffer.extend_from_slice(&[0u8; 4]);
    buffer.extend_from_slice(&(parent as usize as u64).to_ne_bytes());
    buffer.extend_from_slice(&name_bytes.to_ne_bytes());
    for unit in name.encode_wide() {
        buffer.extend_from_slice(&unit.to_ne_bytes());
    }
    let mut status = [0u8; 16];
    // SAFETY: the buffer is one FILE_RENAME_INFORMATION carrying its name, sized and filled
    // above; both handles are open and the status block is writable.
    let code = unsafe {
        NtSetInformationFile(
            file.cast(),
            &mut status,
            buffer.as_ptr().cast(),
            buffer.len() as u32,
            FILE_RENAME_INFORMATION,
        )
    };
    match code {
        0 => Ok(()),
        NAME_COLLISION => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "the export name is already taken",
        )),
        other => Err(std::io::Error::other(format!(
            "the handle-relative rename was refused (NTSTATUS {other:#x})"
        ))),
    }
}

/// What can stop a publication at the shared commit gate.
#[cfg(windows)]
#[derive(Debug)]
pub(super) enum CommitStop {
    Closed,
    Canceled,
    LeaseLowered,
}

/// The one commit gate every publication passes: a close, a cancellation, or a permission that
/// was lowered after the call was admitted stops the commit, whatever the live level reads now.
/// A stop that wins here leaves what already committed in place; the gate is not a rollback.
#[cfg(windows)]
pub(super) fn commit_gate(
    closed: &tokio_util::sync::CancellationToken,
    cancellation: &tokio_util::sync::CancellationToken,
    lease: &meka_base::permission::PermissionLease,
) -> std::result::Result<(), CommitStop> {
    if closed.is_cancelled() {
        return Err(CommitStop::Closed);
    }
    if cancellation.is_cancelled() {
        return Err(CommitStop::Canceled);
    }
    if lease.is_revoked() {
        return Err(CommitStop::LeaseLowered);
    }
    Ok(())
}

#[cfg(windows)]
impl CommitStop {
    /// The honest partial report: what stopped the export and what was published before it,
    /// which remains on disk.
    pub(super) fn report(&self, committed: usize) -> String {
        match self {
            Self::Closed => format!(
                "the handle was closed during the export; {committed} file(s) were published \
                 before the close and remain"
            ),
            Self::Canceled => format!(
                "the export was cancelled; {committed} file(s) were published before the stop \
                 and remain"
            ),
            Self::LeaseLowered => format!(
                "permission was lowered during the export; {committed} file(s) were published \
                 before the lease ended and remain"
            ),
        }
    }
}

/// Stage one native exported file into a temporary sibling of its destination. The source is
/// read to exactly the length it announced and refused if it changes while it is copied: what the
/// export later publishes is what the plan admitted, or nothing. The publication itself is a
/// separate step, so the gate can run again between the copy and the rename.
#[cfg(windows)]
pub(super) fn stage_export_file(
    source: &std::path::Path,
    target: &std::path::Path,
) -> std::result::Result<ExportTemp, String> {
    use std::{io::Read as _, os::windows::io::AsRawHandle as _};

    use sha2::Digest as _;

    let (temporary, mut writer) = ExportTemp::create_writer(target)?;
    let sealed = (|| {
        let mut reader = std::fs::File::open(source)
            .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
        let before = reader
            .metadata()
            .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
        let before_identity = file_identity(reader.as_raw_handle())
            .map_err(|error| format!("cannot identify {}: {error}", source.display()))?;
        let expected = before.len();
        let mut hasher = sha2::Sha256::new();
        let mut buffer = [0u8; 64 * meka_base::text::KIB];
        let mut copied = 0u64;
        while copied < expected {
            let room = usize::try_from(expected - copied).unwrap_or(buffer.len());
            let take = room.min(buffer.len());
            let read = reader
                .read(buffer.get_mut(..take).unwrap_or_default())
                .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
            if read == 0 {
                break;
            }
            hasher.update(buffer.get(..read).unwrap_or_default());
            std::io::Write::write_all(&mut writer, buffer.get(..read).unwrap_or_default())
                .map_err(|error| format!("cannot write {}: {error}", target.display()))?;
            copied = copied.saturating_add(read as u64);
        }
        let mut extra = [0u8];
        let grew = reader
            .read(&mut extra)
            .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
        let after = reader
            .metadata()
            .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
        let after_identity = file_identity(reader.as_raw_handle())
            .map_err(|error| format!("cannot identify {}: {error}", source.display()))?;
        if copied != expected
            || grew != 0
            || after.len() != before.len()
            || after_identity != before_identity
        {
            return Err(format!(
                "{} changed while it was copied; nothing is published from it",
                source.display()
            ));
        }
        Ok((copied, hasher.finalize().into()))
    })();
    let (copied, digest) = sealed?;
    drop(writer);
    let mut temporary = temporary;
    temporary.sealed(copied, digest);
    Ok(temporary)
}

/// The digest an entry with no bytes carries: the hash of nothing.
#[cfg(windows)]
pub(super) fn empty_digest() -> [u8; 32] {
    use sha2::Digest as _;

    sha2::Sha256::new().finalize().into()
}

/// The snapshot of one Windows-backed stage source: every entry as the fence read it, and the
/// announced bytes, read once through the handles that bound them. The manifest travels before
/// the bytes and the runner re-checks every digest as it writes, so what lands in the guest-owned
/// workspace is exactly what this walk read.
#[cfg(windows)]
pub(super) struct StageSnapshot {
    entries: Vec<meka_base::subshell::TransferEntry>,
    payload: Vec<u8>,
}

/// Walk one Windows-backed stage source under the native read fence and return its snapshot: the
/// same refusal set the runner's own walk applies (a reparse point, a hard link, a name outside
/// the transfer grammar), with every file read to exactly the length it announced and refused if
/// it changed while it was read. The announced bytes are bounded by the workspace quota before
/// any of them are held, so an upload can never carry more than the workspace may hold.
#[cfg(windows)]
pub(super) fn snapshot_stage_tree(
    root: &std::path::Path,
    quota_bytes: u64,
    directories: &meka_base::paths::Directories,
) -> std::result::Result<StageSnapshot, String> {
    verify_native_ancestors(root)?;
    check_real_directory(root)?;
    // The walk's joined names are compared against Meka's private directories, so the walk starts
    // from the canonical spelling: nothing below may cross a reparse point (the walk refuses each
    // one), which makes every name joined beneath this root canonical as well.
    let root = meka_base::fs::strip_verbatim(
        std::fs::canonicalize(root)
            .map_err(|error| format!("cannot resolve {}: {error}", root.display()))?,
    );
    let private = meka_base::fs::private_directories(directories);
    let mut snapshot = StageSnapshot {
        entries: Vec::new(),
        payload: Vec::new(),
    };
    snapshot_directory(&root, &mut Vec::new(), quota_bytes, &private, &mut snapshot)?;
    Ok(snapshot)
}

/// The walk itself: one directory's names in a stable order, each entry judged on the metadata of
/// the object its name resolved to, never on the name alone. A directory under one of Meka's own
/// is carried as an empty directory — the view its mask gives the sandboxed shell — and never
/// walked into.
#[cfg(windows)]
pub(super) fn snapshot_directory(
    directory: &std::path::Path,
    relative: &mut Vec<String>,
    quota_bytes: u64,
    private: &[std::path::PathBuf],
    snapshot: &mut StageSnapshot,
) -> std::result::Result<(), String> {
    use std::os::windows::fs::MetadataExt as _;

    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
    names.sort();
    for name in names {
        let Some(text) = name.to_str() else {
            return Err(format!(
                "{} is not Unicode; nothing is staged from a name the wire cannot carry",
                name.to_string_lossy()
            ));
        };
        if !meka_base::subshell::is_transfer_component(text) {
            return Err(format!("invalid source name: {text:?}"));
        }
        relative.push(text.to_owned());
        let path = relative.join("/");
        if !meka_base::subshell::is_transfer_entry_path(&path) {
            return Err(format!("a source path is too long or too deep: {path:?}"));
        }
        let child = directory.join(&name);
        let metadata = std::fs::symlink_metadata(&child)
            .map_err(|error| format!("cannot inspect {}: {error}", child.display()))?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(format!(
                "{} is a symlink or reparse point; nothing is read through one",
                child.display()
            ));
        }
        if snapshot.entries.len() >= meka_base::subshell::MAX_TRANSFER_ENTRIES {
            return Err(format!(
                "the source has more than {} entries",
                meka_base::subshell::MAX_TRANSFER_ENTRIES
            ));
        }
        let modified = metadata.modified().map_err(|error| {
            format!(
                "cannot read {}'s modification time: {error}",
                child.display()
            )
        })?;
        let (modified_secs, modified_nanos) = meka_base::subshell::system_time_parts(modified);
        // A masked path is carried as the empty directory the sandboxed shell sees behind its
        // mask; the store the mask hides is read by no walk.
        let hidden = {
            let text = child.to_string_lossy();
            private.iter().any(|directory| {
                meka_base::subshell::windows_beneath(&text, &directory.to_string_lossy())
            })
        };
        if hidden {
            snapshot.entries.push(meka_base::subshell::TransferEntry {
                root: 0,
                path,
                len: 0,
                modified_secs,
                modified_nanos,
                digest: meka_base::subshell::digest_hex(&empty_digest()),
                directory: true,
                // Windows holds no POSIX mode to carry; announce the unmasked default, which
                // the guest narrows to owner-only in its private workspace either way.
                mode: 0o777,
            });
            relative.pop();
            continue;
        }
        if metadata.is_dir() {
            check_real_directory(&child)?;
            snapshot.entries.push(meka_base::subshell::TransferEntry {
                root: 0,
                path,
                len: 0,
                modified_secs,
                modified_nanos,
                digest: meka_base::subshell::digest_hex(&empty_digest()),
                directory: true,
                mode: 0o777,
            });
            snapshot_directory(&child, relative, quota_bytes, private, snapshot)?;
        } else if metadata.is_file() {
            let len = metadata.len();
            // A declared length past any one budget is refused before the copy allocates or
            // writes for it.
            if len > meka_base::subshell::MAX_TRANSFER_FILE_BYTES {
                return Err(format!("{path} is larger than one transferred file may be"));
            }
            let held = snapshot.payload.len() as u64;
            if held.saturating_add(len) > quota_bytes
                || held.saturating_add(len) > meka_base::subshell::MAX_TRANSFER_BYTES
            {
                return Err(format!(
                    "the source is larger than the {quota_bytes} byte scratch quota"
                ));
            }
            let (bytes, digest) = read_snapshot_file(&child, &path, len)?;
            snapshot.payload.extend_from_slice(&bytes);
            snapshot.entries.push(meka_base::subshell::TransferEntry {
                root: 0,
                path,
                len,
                modified_secs,
                modified_nanos,
                digest: meka_base::subshell::digest_hex(&digest),
                directory: false,
                // Windows holds no POSIX mode to carry; announce the unmasked default, which
                // the guest narrows to owner-only in its private workspace either way.
                mode: 0o666,
            });
        } else {
            return Err(format!(
                "{} is not a regular file or a real directory; nothing else is staged",
                child.display()
            ));
        }
        relative.pop();
    }
    Ok(())
}

/// Read one file for a stage snapshot under the fence `stage_export_file` publishes under: the
/// object is identified at the handle it is read from, exactly the announced length is read and
/// hashed, and a file that grew or was replaced while it was read refuses the snapshot instead of
/// carrying a mixture of moments into the workspace.
#[cfg(windows)]
pub(super) fn read_snapshot_file(
    path: &std::path::Path,
    entry_path: &str,
    expected_len: u64,
) -> std::result::Result<(Vec<u8>, [u8; 32]), String> {
    use std::{io::Read as _, os::windows::io::AsRawHandle as _};

    use sha2::Digest as _;

    let mut reader = std::fs::File::open(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let before = reader
        .metadata()
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let before_identity = file_identity(reader.as_raw_handle())
        .map_err(|error| format!("cannot identify {}: {error}", path.display()))?;
    if file_link_count(&reader)
        .map_err(|error| format!("cannot identify {}: {error}", path.display()))?
        != 1
    {
        return Err(format!(
            "{entry_path} has another name; a stage refuses a file another name can change"
        ));
    }
    let capacity = usize::try_from(expected_len).unwrap_or(usize::MAX);
    let mut bytes = Vec::with_capacity(capacity.min(64 * meka_base::text::KIB));
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * meka_base::text::KIB];
    let mut copied = 0u64;
    while copied < expected_len {
        let room = usize::try_from(expected_len - copied).unwrap_or(buffer.len());
        let take = room.min(buffer.len());
        let read = reader
            .read(buffer.get_mut(..take).unwrap_or_default())
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).unwrap_or_default();
        hasher.update(chunk);
        bytes.extend_from_slice(chunk);
        copied = copied.saturating_add(read as u64);
    }
    let mut extra = [0u8];
    let grew = reader
        .read(&mut extra)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let after = reader
        .metadata()
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let after_identity = file_identity(reader.as_raw_handle())
        .map_err(|error| format!("cannot identify {}: {error}", path.display()))?;
    let after_links = file_link_count(&reader)
        .map_err(|error| format!("cannot identify {}: {error}", path.display()))?;
    if copied != expected_len
        || grew != 0
        || after.len() != before.len()
        || after_identity != before_identity
        || after_links != 1
    {
        return Err(format!(
            "{entry_path} changed while it was staged; nothing is staged from it"
        ));
    }
    Ok((bytes, hasher.finalize().into()))
}

/// The bytes an upload follows its request with: one manifest line carrying the snapshot's
/// entries in the frame shape a transfer answers with, then every file's announced bytes in
/// manifest order.
#[cfg(windows)]
pub(super) fn upload_stream(op: &str, snapshot: &StageSnapshot) -> anyhow::Result<Vec<u8>> {
    let mut stream = meka_base::subshell::Frame::Manifest {
        op: op.to_owned(),
        roots: Vec::new(),
        entries: snapshot.entries.clone(),
    }
    .encode()?;
    stream.extend_from_slice(&snapshot.payload);
    Ok(stream)
}

/// Remove one staged temporary through the handle that names it, so what is removed is the
/// object the export created and never a name that meanwhile came to name something else.
#[cfg(windows)]
pub(super) fn remove_staged(path: &std::path::Path, expected: FileIdentity) {
    use std::os::windows::io::AsRawHandle as _;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let Ok(staged) = open_staged(path) else {
        return;
    };
    let identity = match file_identity(staged.as_raw_handle()) {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(
                "cannot identify the staged file {}: {error}",
                path.display()
            );
            return;
        }
    };
    if identity != expected {
        tracing::warn!(
            "the staged file {} now names another object; the export leaves it alone",
            path.display()
        );
        return;
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is open on the verified file and the buffer is one disposition record.
    let deleted = unsafe {
        SetFileInformationByHandle(
            staged.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if deleted == 0 {
        tracing::warn!(
            "cannot remove the staged file {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
}

/// Create every directory between the admitted `root` and `target`, one component at a time,
/// refusing an existing entry that is not a real directory. Creating a level by name cannot pass
/// through a link, and the metadata check on an existing level refuses one planted there.
#[cfg(windows)]
pub(super) fn create_verified_directories(
    root: &std::path::Path,
    target: &std::path::Path,
) -> std::result::Result<(), String> {
    use std::path::Component;

    let relative = target.strip_prefix(root).map_err(|_| {
        format!(
            "{} is outside the export destination {}",
            target.display(),
            root.display()
        )
    })?;
    let mut current = root.to_path_buf();
    check_real_directory(&current)?;
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(format!("invalid export path: {}", target.display()));
        }
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(_) => check_real_directory(&current)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .map_err(|error| format!("cannot create {}: {error}", current.display()))?;
                check_real_directory(&current)?;
            }
            Err(error) => return Err(format!("cannot read {}: {error}", current.display())),
        }
    }
    Ok(())
}

/// Refuse a path that is not a real directory: a reparse point is never followed.
#[cfg(windows)]
pub(super) fn check_real_directory(path: &std::path::Path) -> std::result::Result<(), String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if metadata.file_attributes() & 0x400 != 0 {
        return Err(format!(
            "{} is a symlink or reparse point; nothing is read through one",
            path.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    Ok(())
}

/// Check the ancestors of a native path, so a junction above the final object cannot lead a walk
/// outside the grant.
#[cfg(windows)]
pub(super) fn verify_native_ancestors(path: &std::path::Path) -> std::result::Result<(), String> {
    let mut ancestors: Vec<&std::path::Path> = path.ancestors().skip(1).collect();
    ancestors.reverse();
    for ancestor in ancestors {
        check_real_directory(ancestor)?;
    }
    Ok(())
}

/// One export source spelling resolved to a scratch handle's workspace when it names one: the
/// workspace the snapshot landed in is what the model was told to work in, so `/workspace` and the
/// staged path are the same directory to it.
#[cfg(windows)]
pub(super) fn scratch_workspace_alias<'path>(
    handle: &meka_base::subshell::Handle,
    path: &'path str,
) -> std::borrow::Cow<'path, str> {
    let Some(scratch) = handle.scratch() else {
        return std::borrow::Cow::Borrowed(path);
    };
    if path == "/workspace" {
        return std::borrow::Cow::Owned(scratch.path.clone());
    }
    if let Some(rest) = path.strip_prefix("/workspace/") {
        return std::borrow::Cow::Owned(format!("{}/{}", scratch.path, rest));
    }
    std::borrow::Cow::Borrowed(path)
}

/// The export targets within the staged source region that no longer match the snapshot: what
/// exporting back would silently lose.
///
/// The baseline is the only witness: a file that changed since the copy, one deleted since, and
/// one that appeared where the snapshot had none each refuse the plan. They would be lost to
/// whoever changed them, and no flag buys that back.
#[cfg(windows)]
pub(super) fn scratch_conflicts(
    scratch: &meka_base::subshell::ScratchState,
    files: &[(PlannedSource, std::path::PathBuf)],
) -> Vec<String> {
    let mut conflicts = Vec::new();
    for (_source, target) in files {
        let Ok(relative) = target.strip_prefix(&scratch.source_root) else {
            continue;
        };
        let display = target.display().to_string();
        let Some(key) = relative.to_str() else {
            conflicts.push(format!(
                "{display}: the path cannot be compared with the snapshot because it is not Unicode"
            ));
            continue;
        };
        let key = key.replace('\\', "/");
        let baseline = scratch.baseline.get(&key).or_else(|| {
            // A Windows source is case-insensitive, so the baseline is matched the way the
            // filesystem would. A guest source is not: two names that differ only in case are two
            // files there, and the exact key is the only one that names the staged one.
            (!scratch.guest_source)
                .then(|| {
                    scratch
                        .baseline
                        .iter()
                        .find(|(staged, _)| staged.eq_ignore_ascii_case(&key))
                        .map(|(_, entry)| entry)
                })
                .flatten()
        });
        let current = match std::fs::symlink_metadata(target) {
            Ok(current) => Some(current),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                conflicts.push(format!("{display}: cannot be read: {error}"));
                continue;
            }
        };
        match (baseline, current) {
            (Some(baseline), Some(current)) => {
                let changed = current.len() != baseline.len
                    || current
                        .modified()
                        .map(|stamp| stamp != baseline.modified)
                        .unwrap_or(true)
                    || file_digest(target)
                        .map(|digest| digest != baseline.digest)
                        .unwrap_or(true);
                if changed {
                    conflicts.push(format!("{display}: changed after it was staged"));
                }
            }
            (Some(_), None) => {
                conflicts.push(format!("{display}: deleted after it was staged"));
            }
            (None, Some(_)) => conflicts.push(format!("{display}: appeared after staging")),
            (None, None) => {}
        }
    }
    conflicts
}

/// The SHA-256 of one file, streamed; `None` when it cannot be read.
#[cfg(windows)]
pub(super) fn file_digest(path: &std::path::Path) -> Option<[u8; 32]> {
    use std::io::Read as _;

    use sha2::Digest as _;

    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * meka_base::text::KIB];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            return Some(hasher.finalize().into());
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
}

/// Where one export destination resolves beneath the handle's own working-directory grant, as the
/// typed destination a runner-side copy writes under. The spelling must name this handle's
/// distribution in one of the WSL share forms; a destination anywhere else keeps the export on the
/// host path. The scratch workspace counts as the grant when the handle has one: it is the working
/// directory its request mounted.
#[cfg(windows)]
pub(super) fn runner_copy_destination(
    handle: &meka_base::subshell::Handle,
    destination: &str,
) -> Option<meka_base::subshell::ExportSource> {
    let directory =
        meka_base::paths::WslDirectory::from_run_directory(std::path::Path::new(destination))
            .ok()??;
    if !directory
        .distribution()
        .eq_ignore_ascii_case(handle.target().distribution())
    {
        return None;
    }
    let source = handle.export_source(directory.guest_path())?;
    match source.root {
        meka_base::subshell::ExportRoot::Scratch if handle.scratch().is_some() => Some(source),
        meka_base::subshell::ExportRoot::Mounted(0) if handle.scratch().is_none() => Some(source),
        _ => None,
    }
}

/// The destination one runner-side copy publishes under, or `None` when the export keeps its
/// current host path: every source must map to a guest path under the request mounts, and the
/// destination must resolve beneath the handle's own working-directory grant. That is the whole
/// routing rule; anything outside it is a host publication, with the host's identity checks and
/// its no-replace rename.
#[cfg(windows)]
pub(super) fn runner_copy_route(
    handle: &meka_base::subshell::Handle,
    paths: &[String],
    spelled: &str,
    resolved: &str,
) -> Option<meka_base::subshell::ExportSource> {
    if paths.is_empty()
        || !paths.iter().all(|path| {
            let path = scratch_workspace_alias(handle, path);
            meka_base::subshell::windows_components(&path).is_none()
                && guest_export_source(handle, &path).is_ok()
        })
    {
        return None;
    }
    runner_copy_destination(handle, spelled).or_else(|| runner_copy_destination(handle, resolved))
}

#[cfg(windows)]
pub(super) fn plan_export(
    handle: &meka_base::subshell::Handle,
    cwd: &meka_base::workspace::SharedCwd,
    scope: &meka_base::workspace::WriteScope,
    level: Permission,
    paths: &[String],
    destination: &str,
) -> Result<ExportPlan> {
    let spelled = meka_base::workspace::resolve_against_cwd(cwd, destination);
    let resolved = meka_base::workspace::resolve_existing_prefix(&spelled);
    let destination = std::fs::metadata(&resolved)
        .map_err(|error| {
            subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "the export destination must be an existing directory: {}: {error}",
                    spelled.display()
                ),
            )
        })
        .and_then(|metadata| {
            if metadata.is_dir() {
                Ok(resolved)
            } else {
                Err(subshell_error(
                    SUBSHELL_EXPORT,
                    format!(
                        "the export destination is not a directory: {}",
                        spelled.display()
                    ),
                ))
            }
        })?;
    // The routing decision, judged before any host-side publication rule: when every source maps
    // to a guest path under the request mounts and the destination resolves beneath the handle's
    // own working-directory grant, the runner copies the files itself and the host publishes
    // nothing on this machine, so the destination's volume identity is not this host's business.
    let routed = runner_copy_route(
        handle,
        paths,
        &spelled.to_string_lossy(),
        &destination.to_string_lossy(),
    );
    if routed.is_none() {
        // The door for the publication's guarantees: a destination that cannot offer stable
        // identities, a no-replace rename bound to a held directory, and a deletion that names one
        // object is refused before the plan, never trusted to behave at the commit. Judged before
        // the workspace bound so one refusal can say both rules and their one remedy, rather than
        // sending the caller to a destination the next rule will refuse anyway.
        meka_base::fs::require_file_identity_volume(
            &destination,
            "the export's identity checks and no-replace publication",
        )
        .map_err(|refusal| {
            let remedy = export_identity_remedy(
                level,
                scope
                    .admit_shown_at(level, cwd, &spelled, &destination)
                    .is_ok(),
            );
            subshell_error(SUBSHELL_EXPORT, format!("{refusal}; {remedy}"))
        })?;
    }
    scope
        .admit_shown_at(level, cwd, &spelled, &destination)
        .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?;
    if paths.is_empty() {
        return Err(subshell_error(SUBSHELL_EXPORT, "no paths to export"));
    }
    let private = meka_base::fs::private_directories(scope.directories());

    let mut plan = ExportPlan {
        root: destination.clone(),
        files: Vec::new(),
        directories: Vec::new(),
        seen: std::collections::HashSet::new(),
        guest_sources: Vec::new(),
        runner_destination: routed,
    };
    for path in paths {
        let path = scratch_workspace_alias(handle, path);
        let path: &str = &path;
        if meka_base::subshell::windows_components(path).is_some() {
            let source = export_source(handle, path, scope.directories())?;
            let name = source.file_name().ok_or_else(|| {
                subshell_error(SUBSHELL_EXPORT, format!("not a file name: {path:?}"))
            })?;
            let target = destination.join(name);
            collect_export(&source, &target, &private, &mut plan)?;
        } else {
            let source = guest_export_source(handle, path)?;
            plan.guest_sources.push(source);
        }
    }
    preflight_export(&plan).map_err(|detail| subshell_error(SUBSHELL_EXPORT, detail))?;
    if let Some(scratch) = handle.scratch() {
        let conflicts = scratch_conflicts(scratch, &plan.files);
        if !conflicts.is_empty() {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "exporting back over the staged source would lose changes the snapshot does \
                     not hold:\n{}",
                    conflicts
                        .iter()
                        .map(|conflict| format!("  {conflict}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
            ));
        }
    }
    Ok(plan)
}

/// One guest export source as the wire carries it: the request root the handle admitted the path
/// under and the validated components beneath it. The runner resolves it beneath the root it
/// opens itself, so no free-standing absolute path travels and no path walk decides authority.
#[cfg(windows)]
pub(super) fn guest_export_source(
    handle: &meka_base::subshell::Handle,
    path: &str,
) -> Result<meka_base::subshell::ExportSource> {
    if !(path.starts_with('/')
        && !path.contains('\0')
        && !path.contains('\\')
        && meka_base::subshell::is_normalized_guest_path(path))
    {
        return Err(subshell_error(
            SUBSHELL_EXPORT,
            format!(
                "not an absolute normalized Linux path (a Windows separator is not a path \
                 character here): {path:?}"
            ),
        ));
    }
    if !handle.admits_path(path) {
        return Err(subshell_error(
            SUBSHELL_EXPORT,
            format!("{path:?} is outside the handle's admitted scope"),
        ));
    }
    handle.export_source(path).ok_or_else(|| {
        subshell_error(
            SUBSHELL_EXPORT,
            format!("{path:?} is outside the handle's admitted scope"),
        )
    })
}

/// How a transfer run ended when it was not an error.
#[cfg(windows)]
pub(super) enum TransferRun {
    /// The response was complete.
    Done,
    /// Permission was lowered while the transfer ran.
    Lowered,
    /// The call was cancelled while the transfer ran.
    Cancelled,
    /// The runner was stopped for another reason.
    Stopped,
}

/// Launch one transfer request and read its response to the end, interrupting the run when the
/// lease ends or the call is cancelled. A dropped run kills the runner's process tree. `streamed`
/// selects the reader for the response: the file-streaming one for a transfer that carries each
/// file's bytes after its manifest, and the report one for a copy, whose answer names the file it
/// published and reports its size and digest.
#[cfg(windows)]
pub(super) async fn drive_transfer(
    target: &meka_base::subshell::Target,
    op: &str,
    frame: &[u8],
    lease: &meka_base::permission::PermissionLease,
    context: &crate::ToolContext,
    streamed: bool,
    visitor: &mut dyn meka_base::subshell::TransferVisitor,
) -> std::result::Result<TransferRun, String> {
    let timeout = meka_base::subshell::TRANSFER_TIMEOUT;
    let launched = tokio::select! {
        biased;
        () = lease.revoked() => return Ok(TransferRun::Lowered),
        () = context.cancellation.cancelled() => return Ok(TransferRun::Cancelled),
        launched = tokio::time::timeout(
            timeout,
            meka_base::sandbox::wsl_host::launch(target, frame),
        ) => launched,
    };
    let tree = match launched {
        Ok(launched) => launched.map_err(|error| format!("{error:#}"))?,
        Err(_) => {
            return Err(format!(
                "timed out after {}ms starting the transfer",
                timeout.as_millis()
            ));
        }
    };
    let collected = tokio::select! {
        biased;
        () = lease.revoked() => return Ok(TransferRun::Lowered),
        () = context.cancellation.cancelled() => return Ok(TransferRun::Cancelled),
        collected = meka_base::sandbox::wsl_host::collect_transfer(
            tree,
            op,
            timeout,
            Some(meka_base::process::Stop::Graceful(&context.cancellation)),
            streamed,
            visitor,
        ) => collected,
    };
    match collected {
        Ok(meka_base::sandbox::wsl_host::Collected::Done) => Ok(TransferRun::Done),
        Ok(meka_base::sandbox::wsl_host::Collected::Stopped) => Ok(TransferRun::Stopped),
        Err(error) => Err(format!("{error:#}")),
    }
}

/// Join one manifest path below the directory its root names, one validated component at a time.
#[cfg(windows)]
pub(super) fn join_transfer_path(
    base: &std::path::Path,
    path: &str,
) -> std::result::Result<std::path::PathBuf, String> {
    let mut target = base.to_path_buf();
    for component in path.split('/') {
        export_component(std::ffi::OsStr::new(component))?;
        target.push(component);
    }
    Ok(target)
}

/// One file the guest is streaming, from its `File` header until its last byte.
#[cfg(windows)]
pub(super) struct OpenGuestFile {
    entry: meka_base::subshell::TransferEntry,
    target: std::path::PathBuf,
    temporary: ExportTemp,
    writer: std::fs::File,
    written: u64,
    hasher: sha2::Sha256,
}

/// One file written to a temporary sibling of the export root, waiting for the transfer's `Done`
/// and a successful runner exit before it takes its destination name.
#[cfg(windows)]
pub(super) struct PendingGuestFile {
    temporary: ExportTemp,
    target: std::path::PathBuf,
}

/// One transfer manifest as the plan records it: its entries by source index and relative path.
#[cfg(windows)]
pub(super) type PlannedEntries =
    std::collections::HashMap<(usize, String), meka_base::subshell::TransferEntry>;

/// Plan one transfer manifest the way an export plans it before anything is written: every name
/// claimed, every name already taken refused, the scratch baseline checked against the whole file
/// list, and the destination chains preflighted. The entries come back by source index and
/// relative path; the caller admits the plan's directories before the transfer writes anything.
#[cfg(windows)]
pub(super) fn plan_guest_manifest(
    plan: &mut ExportPlan,
    handle: &meka_base::subshell::Handle,
    scratch: Option<&meka_base::subshell::ScratchState>,
    sources: &[meka_base::subshell::ExportSource],
    roots: &[meka_base::subshell::TransferRoot],
    entries: &[meka_base::subshell::TransferEntry],
) -> anyhow::Result<PlannedEntries> {
    use anyhow::ensure;

    ensure!(
        roots.len() == sources.len(),
        "the runner read {} source(s), not {}",
        roots.len(),
        sources.len()
    );
    let mut planned = std::collections::HashMap::new();
    let mut bases = Vec::with_capacity(roots.len());
    for (root, source) in roots.iter().zip(sources) {
        ensure!(
            root.source == *source,
            "the runner read {:?}, not the source the request named",
            root.source
        );
        let expected_name = handle.export_name(source).ok_or_else(|| {
            anyhow::anyhow!("the export source has no name a host could publish it under")
        })?;
        ensure!(
            root.name == expected_name,
            "the runner named the source {:?}, not its own final component",
            root.name
        );
        export_component(std::ffi::OsStr::new(&root.name))
            .map_err(|detail| anyhow::anyhow!("{detail}"))?;
        let base = plan.root.join(&root.name);
        claim_export_target(plan, &base).map_err(|detail| anyhow::anyhow!("{detail}"))?;
        if root.directory {
            plan.directories.push(base.clone());
        }
        bases.push((base, root.directory));
    }
    let mut seen = std::collections::HashSet::new();
    let mut file_roots = vec![0usize; roots.len()];
    for entry in entries {
        ensure!(
            entry.root < roots.len(),
            "a manifest entry names an unknown source"
        );
        ensure!(
            seen.insert((entry.root, entry.path.clone())),
            "the manifest names {:?} twice",
            entry.path
        );
        let (base, directory) = bases
            .get(entry.root)
            .ok_or_else(|| anyhow::anyhow!("a manifest entry names an unknown source"))?;
        if entry.directory {
            ensure!(*directory, "a file source cannot carry a directory entry");
            let target = join_transfer_path(base, &entry.path)
                .map_err(|detail| anyhow::anyhow!("{detail}"))?;
            claim_export_target(plan, &target).map_err(|detail| anyhow::anyhow!("{detail}"))?;
            plan.directories.push(target);
            continue;
        }
        ensure!(
            entry.parsed_digest().is_some(),
            "invalid transfer digest: {:?}",
            entry.digest
        );
        let target = if *directory {
            let target = join_transfer_path(base, &entry.path)
                .map_err(|detail| anyhow::anyhow!("{detail}"))?;
            claim_export_target(plan, &target).map_err(|detail| anyhow::anyhow!("{detail}"))?;
            planned_destination(&target).map_err(|error| anyhow::anyhow!("{error:#}"))?;
            target
        } else {
            let root = roots
                .get(entry.root)
                .ok_or_else(|| anyhow::anyhow!("a manifest entry names an unknown source"))?;
            ensure!(
                entry.path == root.name,
                "a file source's only entry must be the file itself"
            );
            let count = file_roots
                .get_mut(entry.root)
                .ok_or_else(|| anyhow::anyhow!("a manifest entry names an unknown source"))?;
            *count = count.saturating_add(1);
            planned_destination(base).map_err(|error| anyhow::anyhow!("{error:#}"))?;
            base.clone()
        };
        planned.insert((entry.root, entry.path.clone()), entry.clone());
        plan.files.push((
            PlannedSource::Guest {
                root: entry.root,
                path: entry.path.clone(),
                len: entry.len,
            },
            target,
        ));
    }
    for (index, root) in roots.iter().enumerate() {
        if !root.directory {
            ensure!(
                file_roots.get(index) == Some(&1),
                "a file source must name exactly one file"
            );
        }
    }
    if let Some(scratch) = scratch {
        let conflicts = scratch_conflicts(scratch, &plan.files);
        if !conflicts.is_empty() {
            anyhow::bail!(
                "exporting back over the staged source would lose changes the snapshot does \
                 not hold:\n{}",
                conflicts
                    .iter()
                    .map(|conflict| format!("  {conflict}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
    }
    preflight_export(plan).map_err(|detail| anyhow::anyhow!("{detail}"))?;
    Ok(planned)
}

/// The host visitor that turns one export transfer into the same plan a native export builds: the
/// manifest is admitted, refused, or planned before any byte arrives, then each streamed file is
/// written to a temporary sibling and published under the existing no-replace and identity rules.
/// The manifest's mode travels with each entry, and a guest-side destination holds it exactly;
/// the Windows filesystem this host writes to holds no POSIX mode to land it at, so an export
/// received here arrives at the mode NTFS gives a new file, and the mode the guest announced is
/// carried on the wire for the destinations that can hold it.
#[cfg(windows)]
pub(super) struct GuestExportVisitor<'a> {
    site: &'a crate::session::ToolSite,
    scope: &'a meka_base::workspace::WriteScope,
    permission: &'a meka_base::permission::SharedPermission,
    cancellation: &'a tokio_util::sync::CancellationToken,
    closed: &'a tokio_util::sync::CancellationToken,
    /// The lease the call was admitted under, rechecked at every commit: a live level that still
    /// reads high after a downgrade and a raise is not the authority the call was given.
    lease: &'a meka_base::permission::PermissionLease,
    handle: &'a meka_base::subshell::Handle,
    plan: &'a mut ExportPlan,
    sources: &'a [meka_base::subshell::ExportSource],
    /// The staged workspace this handle runs in, when it has one.
    pub(super) scratch: Option<&'a meka_base::subshell::ScratchState>,
    /// Every file the manifest announced, by source index and relative path.
    entries: std::collections::HashMap<(usize, String), meka_base::subshell::TransferEntry>,
    open: Option<OpenGuestFile>,
    /// Files whose bytes and digest were accepted and wait for `complete`.
    pending: Vec<PendingGuestFile>,
    streamed: usize,
}

#[cfg(windows)]
impl<'a> GuestExportVisitor<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        site: &'a crate::session::ToolSite,
        scope: &'a meka_base::workspace::WriteScope,
        permission: &'a meka_base::permission::SharedPermission,
        cancellation: &'a tokio_util::sync::CancellationToken,
        closed: &'a tokio_util::sync::CancellationToken,
        lease: &'a meka_base::permission::PermissionLease,
        handle: &'a meka_base::subshell::Handle,
        plan: &'a mut ExportPlan,
        sources: &'a [meka_base::subshell::ExportSource],
    ) -> Self {
        Self {
            site,
            scope,
            permission,
            cancellation,
            closed,
            lease,
            handle,
            plan,
            sources,
            scratch: None,
            entries: std::collections::HashMap::new(),
            open: None,
            pending: Vec::new(),
            streamed: 0,
        }
    }

    /// How many files the guest streamed to completion.
    pub(super) fn streamed(&self) -> usize {
        self.streamed
    }

    /// How many files the manifest announced.
    pub(super) fn planned(&self) -> usize {
        self.entries.len()
    }

    fn admit(&self, target: &std::path::Path) -> anyhow::Result<()> {
        let live = self.permission.get();
        let resolved = meka_base::workspace::resolve_existing_prefix(target);
        self.scope
            .admit_shown_at(live, &self.site.cwd, target, &resolved)
            .map_err(|refusal| {
                anyhow::anyhow!("the export stopped at {}: {refusal}", target.display())
            })
    }

    fn interrupted(&self) -> Option<anyhow::Error> {
        if self.closed.is_cancelled() {
            return Some(anyhow::anyhow!(
                "the handle was closed during the export; the export ended"
            ));
        }
        if self.cancellation.is_cancelled() {
            return Some(anyhow::anyhow!("the export was cancelled"));
        }
        None
    }
}

#[cfg(windows)]
#[async_trait]
impl meka_base::subshell::TransferVisitor for GuestExportVisitor<'_> {
    async fn manifest(
        &mut self,
        roots: &[meka_base::subshell::TransferRoot],
        entries: &[meka_base::subshell::TransferEntry],
    ) -> anyhow::Result<()> {
        let planned = plan_guest_manifest(
            self.plan,
            self.handle,
            self.scratch,
            self.sources,
            roots,
            entries,
        )?;
        // Directories no file lands in are created only once the transfer has ended; a file's
        // parent directory is created when its bytes arrive. Admission still happens here, so a
        // destination outside the live scope is refused before any byte moves.
        let directories = self.plan.directories.clone();
        for directory in &directories {
            self.admit(directory)?;
        }
        self.entries = planned;
        Ok(())
    }

    async fn begin(&mut self, entry: &meka_base::subshell::TransferEntry) -> anyhow::Result<()> {
        use anyhow::ensure;
        use sha2::Digest as _;

        if let Some(error) = self.interrupted() {
            return Err(error);
        }
        ensure!(self.open.is_none(), "a transfer file arrived mid-payload");
        let planned = self
            .entries
            .get(&(entry.root, entry.path.clone()))
            .ok_or_else(|| anyhow::anyhow!("a transfer file arrived that no manifest named"))?;
        ensure!(!planned.directory, "a directory entry carried file bytes");
        ensure!(
            entry.len == planned.len
                && entry.digest == planned.digest
                && entry.modified_secs == planned.modified_secs
                && entry.modified_nanos == planned.modified_nanos,
            "a transfer file header does not match its manifest entry"
        );
        let (target, _) = self
            .plan
            .files
            .iter()
            .find_map(|(source, target)| match source {
                PlannedSource::Guest { root, path, .. }
                    if root.eq(&entry.root) && path.eq(&entry.path) =>
                {
                    Some((target.to_path_buf(), ()))
                }
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("a transfer file has no planned destination"))?;
        self.admit(&target)?;
        // The temporary is created beside its destination, so every directory between the
        // admitted root and the file has to exist before its bytes arrive. The pass after the
        // transfer still creates the directories no file landed in.
        if let Some(parent) = target.parent() {
            create_verified_directories(&self.plan.root, parent)
                .map_err(|detail| anyhow::anyhow!("{detail}"))?;
        }
        let (temporary, writer) =
            ExportTemp::create_writer(&target).map_err(|detail| anyhow::anyhow!("{detail}"))?;
        self.open = Some(OpenGuestFile {
            entry: entry.clone(),
            target,
            temporary,
            writer,
            written: 0,
            hasher: sha2::Sha256::new(),
        });
        Ok(())
    }

    async fn payload(&mut self, chunk: &[u8]) -> anyhow::Result<()> {
        use std::io::Write as _;

        use sha2::Digest as _;

        if let Some(error) = self.interrupted() {
            return Err(error);
        }
        let open = self
            .open
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("transfer bytes arrived before their file header"))?;
        open.writer
            .write_all(chunk)
            .map_err(|error| anyhow::anyhow!("cannot write {}: {error}", open.target.display()))?;
        open.hasher.update(chunk);
        open.written = open.written.saturating_add(chunk.len() as u64);
        Ok(())
    }

    async fn end(&mut self, _entry: &meka_base::subshell::TransferEntry) -> anyhow::Result<()> {
        use anyhow::ensure;
        use sha2::Digest as _;

        let open = self
            .open
            .take()
            .ok_or_else(|| anyhow::anyhow!("a transfer file ended without its header"))?;
        ensure!(
            open.written == open.entry.len,
            "the runner sent {} byte(s) for {:?}, not the {} it announced",
            open.written,
            open.entry.path,
            open.entry.len
        );
        let digest: [u8; 32] = open.hasher.finalize().into();
        ensure!(
            Some(digest) == open.entry.parsed_digest(),
            "the bytes of {:?} do not match the manifest digest",
            open.entry.path
        );
        drop(open.writer);
        let mut temporary = open.temporary;
        // The sealed identity and digest are what the publication must still find when it opens
        // the file again.
        temporary.sealed(open.written, digest);
        self.pending.push(PendingGuestFile {
            temporary,
            target: open.target,
        });
        self.streamed = self.streamed.saturating_add(1);
        Ok(())
    }

    async fn complete(&mut self) -> anyhow::Result<()> {
        if let Some(error) = self.interrupted() {
            return Err(error);
        }
        let directories = self.plan.directories.clone();
        for directory in &directories {
            self.admit(directory)?;
            create_verified_directories(&self.plan.root, directory)
                .map_err(|detail| anyhow::anyhow!("{detail}"))?;
        }
        let pending = std::mem::take(&mut self.pending);
        let mut committed = Vec::new();
        for pending in pending {
            // The gate again, per publication: a stop or downgrade that won while the bytes moved
            // must not be overtaken by the commit, and the lease the call was admitted under is
            // rechecked, not only the live level.
            if let Err(stop) = commit_gate(self.closed, self.cancellation, self.lease) {
                return Err(anyhow::anyhow!("{}", stop.report(committed.len())));
            }
            if let Some(parent) = pending.target.parent() {
                create_verified_directories(&self.plan.root, parent)
                    .map_err(|detail| anyhow::anyhow!("{detail}"))?;
            }
            self.admit(&pending.target)?;
            let pinned = pending
                .target
                .parent()
                .map(|parent| PinnedDirectory::pin(parent, None))
                .transpose()
                .map_err(|detail| anyhow::anyhow!("{detail}"))?
                .ok_or_else(|| {
                    anyhow::anyhow!("{} has no parent directory", pending.target.display())
                })?;
            match publish_export_temp(pending.temporary, &pending.target, pinned) {
                Ok(_) => committed.push(pending.target.display().to_string()),
                Err(detail) => {
                    return Err(anyhow::anyhow!(
                        "{detail}; {} file(s) were published before it and remain",
                        committed.len()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// One file a runner-side copy publishes: the typed source the runner reads and the typed
/// destination it writes under the grant it holds, the target the plan names for the summary, and
/// the digest and size the planning manifest announced for the file.
#[cfg(windows)]
pub(super) struct RunnerCopy {
    pub(super) source: meka_base::subshell::ExportSource,
    pub(super) destination: meka_base::subshell::ExportSource,
    pub(super) target: std::path::PathBuf,
    pub(super) len: u64,
    pub(super) digest: String,
}

/// The planner for an export whose files the runner copies for itself. Its manifest is claimed,
/// refused, preflighted, and admitted exactly the way the host-side flow plans it; what it adds is
/// one copy request per file, typed for the destination beneath the handle's own
/// working-directory grant. The response's file bytes are read to the end and never staged: the
/// runner has already published each file when its answer arrives.
#[cfg(windows)]
pub(super) struct RunnerCopyPlanner<'a> {
    pub(super) site: &'a crate::session::ToolSite,
    pub(super) scope: &'a meka_base::workspace::WriteScope,
    pub(super) permission: &'a meka_base::permission::SharedPermission,
    pub(super) handle: &'a meka_base::subshell::Handle,
    pub(super) plan: &'a mut ExportPlan,
    pub(super) sources: &'a [meka_base::subshell::ExportSource],
    /// The staged workspace this handle runs in, when it has one.
    pub(super) scratch: Option<&'a meka_base::subshell::ScratchState>,
    /// The typed destination the runner copies beneath: the handle's own working-directory grant.
    pub(super) destination: meka_base::subshell::ExportSource,
    /// One copy request per file the manifest announces.
    pub(super) copies: Vec<RunnerCopy>,
}

#[cfg(windows)]
impl RunnerCopyPlanner<'_> {
    fn admit(&self, target: &std::path::Path) -> anyhow::Result<()> {
        let live = self.permission.get();
        let resolved = meka_base::workspace::resolve_existing_prefix(target);
        self.scope
            .admit_shown_at(live, &self.site.cwd, target, &resolved)
            .map_err(|refusal| {
                anyhow::anyhow!("the export stopped at {}: {refusal}", target.display())
            })
    }
}

#[cfg(windows)]
#[async_trait]
impl meka_base::subshell::TransferVisitor for RunnerCopyPlanner<'_> {
    async fn manifest(
        &mut self,
        roots: &[meka_base::subshell::TransferRoot],
        entries: &[meka_base::subshell::TransferEntry],
    ) -> anyhow::Result<()> {
        plan_guest_manifest(
            self.plan,
            self.handle,
            self.scratch,
            self.sources,
            roots,
            entries,
        )?;
        let directories = self.plan.directories.clone();
        for directory in &directories {
            self.admit(directory)?;
        }
        for (root_index, root) in roots.iter().enumerate() {
            let source_root = self
                .sources
                .get(root_index)
                .ok_or_else(|| anyhow::anyhow!("a manifest root names an unknown source"))?;
            for entry in entries
                .iter()
                .filter(|entry| entry.root == root_index && !entry.directory)
            {
                let mut source = source_root.clone();
                let mut destination = self.destination.clone();
                destination.relative.push(root.name.clone());
                let target = if root.directory {
                    for component in entry.path.split('/') {
                        source.relative.push(component.to_string());
                        destination.relative.push(component.to_string());
                    }
                    self.plan.root.join(&root.name).join(&entry.path)
                } else {
                    self.plan.root.join(&root.name)
                };
                self.copies.push(RunnerCopy {
                    source,
                    destination,
                    target,
                    len: entry.len,
                    digest: entry.digest.clone(),
                });
            }
        }
        Ok(())
    }
}

/// One native export source as the Windows path the host reads itself: the spelling is the
/// operator's grant, resolved as written. A symlink or reparse point is refused rather than
/// followed, and a path that resolves elsewhere is refused because it has left the admitted
/// scope however the link was spelled. A guest source is read by the runner instead.
#[cfg(windows)]
pub(super) fn export_source(
    handle: &meka_base::subshell::Handle,
    path: &str,
    directories: &meka_base::paths::Directories,
) -> Result<std::path::PathBuf> {
    let path = scratch_workspace_alias(handle, path);
    let path: &str = &path;
    if meka_base::subshell::windows_components(path).is_some() {
        if !handle.admits_path(path) {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!("{path:?} is outside the handle's admitted scope"),
            ));
        }
        let native = std::path::PathBuf::from(path);
        let metadata = std::fs::symlink_metadata(&native).map_err(|error| {
            subshell_error(
                SUBSHELL_EXPORT,
                format!("cannot read the export source {path:?}: {error}"),
            )
        })?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "{path:?} is a symlink or reparse point; export sources must be real paths"
                ),
            ));
        }
        if !metadata.is_dir() && !metadata.is_file() {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!("{path:?} is not a regular file or directory"),
            ));
        }
        if metadata.is_file() {
            let links = meka_base::fs::hard_link_count(&native).map_err(|error| {
                subshell_error(SUBSHELL_EXPORT, format!("cannot read {path:?}: {error}"))
            })?;
            if links > 1 {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    format!(
                        "{path:?} has {links} hard links; exporting a file another name can \
                         change would not be the file the scope admitted"
                    ),
                ));
            }
        }
        verify_native_ancestors(&native)
            .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?;
        // The spelling admitted above is the operator's; the directory it resolves to is what the
        // copy actually reads. A junction anywhere below an admitted grant could otherwise carry
        // the read to a tree the grant never named.
        let canonical = std::fs::canonicalize(&native).map_err(|error| {
            subshell_error(
                SUBSHELL_EXPORT,
                format!("cannot resolve the export source {path:?}: {error}"),
            )
        })?;
        if !handle.admits_canonical_windows(&canonical) {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "{path:?} resolves to {}, outside the handle's admitted scope",
                    canonical.display()
                ),
            ));
        }
        // A copy source may never name Meka's own directories. The sandboxed shell sees them
        // masked, so what it can name here is what an empty directory would be; the store behind
        // one is read by nothing that exports.
        let canonical = meka_base::fs::strip_verbatim(canonical);
        let canonical_text = canonical.to_string_lossy();
        for directory in meka_base::fs::private_directories(directories) {
            let directory = directory.to_string_lossy();
            if meka_base::subshell::windows_beneath(&canonical_text, &directory) {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    format!("{path:?} is inside Meka's private directory; nothing is read from it"),
                ));
            }
        }
        return Ok(native);
    }
    Err(subshell_error(
        SUBSHELL_EXPORT,
        format!("{path:?} is not a Windows path; a guest source is read by the runner"),
    ))
}

/// Validate one guest name as the single Windows path component it will become. A Linux name may
/// hold a backslash, a colon, a control character, or a device name, each of which Windows reads as
/// structure rather than as text; joining such a name would silently build a different path.
#[cfg(windows)]
pub(super) fn export_component(name: &std::ffi::OsStr) -> std::result::Result<&str, String> {
    let name = name.to_str().ok_or_else(|| {
        "a source name is not Unicode and cannot be represented as a Windows path".to_string()
    })?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.ends_with(' ')
        || name.ends_with('.')
        || name.encode_utf16().count() > 255
    {
        return Err(format!(
            "{name:?} is not a safe Windows file name: empty, relative, too long, or ending in a \
             dot or space"
        ));
    }
    if name.chars().any(|character| {
        character.is_control()
            || matches!(
                character,
                '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
    }) {
        return Err(format!(
            "{name:?} is not a safe Windows file name: it contains a reserved character"
        ));
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let numbered = |prefix: &str| {
        stem.len() == prefix.len() + 1
            && stem
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            && stem.get(prefix.len()..).is_some_and(|tail| {
                // Windows reserves the device names with a digit, and the superscript digits too:
                // `COM¹` names the COM1 device as surely as `COM1` does.
                matches!(
                    tail,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
    };
    if matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || numbered("COM")
        || numbered("LPT")
    {
        return Err(format!(
            "{name:?} is a reserved Windows device name and cannot be an exported file"
        ));
    }
    Ok(name)
}

/// Record one destination and refuse a second source that differs only in case. NTFS resolves
/// those names to one file, so planning both would copy one over the other.
#[cfg(windows)]
pub(super) fn claim_export_target(
    plan: &mut ExportPlan,
    target: &std::path::Path,
) -> std::result::Result<(), String> {
    let key = target.as_os_str().to_string_lossy().to_lowercase();
    if !plan.seen.insert(key) {
        return Err(format!(
            "{} names the same Windows destination as an earlier source; two sources that differ \
             only in case would overwrite each other",
            target.display()
        ));
    }
    Ok(())
}

/// Refuse, before the first byte moves, a destination that cannot take the planned tree: an
/// existing file where a directory is needed, a directory where a file is needed, or a reparse
/// point at either. The copy repeats these checks on the handles it opens; this pass is what keeps
/// a late refusal from leaving earlier files behind.
#[cfg(windows)]
pub(super) fn preflight_export(plan: &ExportPlan) -> std::result::Result<(), String> {
    for directory in &plan.directories {
        if std::fs::symlink_metadata(directory).is_ok() {
            check_real_directory(directory)?;
        }
        preflight_export_ancestors(&plan.root, directory)?;
    }
    for (_, target) in &plan.files {
        match std::fs::symlink_metadata(target) {
            Ok(metadata) => {
                if metadata.file_attributes() & 0x400 != 0 {
                    return Err(format!(
                        "{} is a symlink or reparse point; nothing is written through one",
                        target.display()
                    ));
                }
                if metadata.is_dir() {
                    return Err(format!(
                        "{} is a directory; the source is a file",
                        target.display()
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot read {}: {error}", target.display())),
        }
        preflight_export_ancestors(&plan.root, target)?;
    }
    Ok(())
}

/// Check every existing directory between the admitted root and `target`, stopping at the first
/// component that does not exist yet. The copy creates those levels one by one.
#[cfg(windows)]
pub(super) fn preflight_export_ancestors(
    root: &std::path::Path,
    target: &std::path::Path,
) -> std::result::Result<(), String> {
    let relative = target.strip_prefix(root).map_err(|_| {
        format!(
            "{} is outside the export destination {}",
            target.display(),
            root.display()
        )
    })?;
    check_real_directory(root)?;
    let mut components = relative.components().peekable();
    let mut current = root.to_path_buf();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            break;
        }
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err(format!("invalid export path: {}", target.display()));
        }
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(_) => check_real_directory(&current)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("cannot read {}: {error}", current.display())),
        }
    }
    Ok(())
}

/// Refuse a destination name that is already taken, or that is not a name a fresh file can be
/// created under.
///
/// Only absence is publishable. No supported provider here can bind the bytes a destination held at
/// plan time to the object a later rename would replace, so "replace this file" is refused now
/// rather than attempted optimistically at commit. The caller exports to a fresh name.
#[cfg(windows)]
pub(super) fn planned_destination(target: &std::path::Path) -> Result<()> {
    match std::fs::symlink_metadata(target) {
        Ok(metadata) => {
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    format!(
                        "{} is a symlink or reparse point; nothing is written through one",
                        target.display()
                    ),
                ));
            }
            if metadata.is_dir() {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    format!("{} is a directory; the source is a file", target.display()),
                ));
            }
            Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "{} already exists at the destination; export to a new name",
                    target.display()
                ),
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(subshell_error(
            SUBSHELL_EXPORT,
            format!("cannot read {}: {error}", target.display()),
        )),
    }
}

/// Add one source subtree to the plan: the files to copy and the directories to create, refusing
/// any entry that is a symlink and any destination name already taken. A path under one of
/// Meka's own directories is carried as the empty directory its mask gives the sandboxed shell,
/// and never walked into: the store behind the mask is exported by nothing.
#[cfg(windows)]
pub(super) fn collect_export(
    source: &std::path::Path,
    target: &std::path::Path,
    private: &[std::path::PathBuf],
    plan: &mut ExportPlan,
) -> Result<()> {
    let name = target.file_name().ok_or_else(|| {
        subshell_error(
            SUBSHELL_EXPORT,
            format!("{} has no file name", target.display()),
        )
    })?;
    export_component(name).map_err(|detail| subshell_error(SUBSHELL_EXPORT, detail))?;
    claim_export_target(plan, target).map_err(|detail| subshell_error(SUBSHELL_EXPORT, detail))?;
    let metadata = std::fs::symlink_metadata(source).map_err(|error| {
        subshell_error(
            SUBSHELL_EXPORT,
            format!("cannot read {}: {error}", source.display()),
        )
    })?;
    if metadata.file_attributes() & 0x400 != 0 {
        return Err(subshell_error(
            SUBSHELL_EXPORT,
            format!(
                "{} is a symlink or reparse point; export sources must be real paths",
                source.display()
            ),
        ));
    }
    // Judged on the canonical spelling: the walk's own names are the operator's, and a short or
    // differently-cased spelling must not carry a walk past the mask.
    let canonical = std::fs::canonicalize(source).map_err(|error| {
        subshell_error(
            SUBSHELL_EXPORT,
            format!("cannot resolve {}: {error}", source.display()),
        )
    })?;
    let canonical = meka_base::fs::strip_verbatim(canonical)
        .to_string_lossy()
        .into_owned();
    if private.iter().any(|directory| {
        meka_base::subshell::windows_beneath(&canonical, &directory.to_string_lossy())
    }) {
        plan.directories.push(target.to_owned());
        return Ok(());
    }
    if !metadata.is_dir() {
        if !metadata.is_file() {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "{} is not a regular file or directory; nothing else is exported",
                    source.display()
                ),
            ));
        }
        planned_destination(target)?;
        let links = meka_base::fs::hard_link_count(source).map_err(|error| {
            subshell_error(
                SUBSHELL_EXPORT,
                format!("cannot read {}: {error}", source.display()),
            )
        })?;
        if links > 1 {
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "{} has {links} hard links; exporting a file another name can change would \
                     not be the file the plan admitted",
                    source.display()
                ),
            ));
        }
        plan.files
            .push((PlannedSource::Native(source.to_owned()), target.to_owned()));
        return Ok(());
    }
    plan.directories.push(target.to_owned());
    for entry in std::fs::read_dir(source).map_err(|error| {
        subshell_error(
            SUBSHELL_EXPORT,
            format!("cannot read {}: {error}", source.display()),
        )
    })? {
        let entry = entry.map_err(|error| {
            subshell_error(
                SUBSHELL_EXPORT,
                format!("cannot read {}: {error}", source.display()),
            )
        })?;
        collect_export(
            &entry.path(),
            &target.join(entry.file_name()),
            private,
            plan,
        )?;
    }
    Ok(())
}
