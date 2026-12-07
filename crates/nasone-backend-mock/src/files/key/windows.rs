//! Windows NTFS key-file operations. Protection, I/O and publication all use
//! the same exclusive handle for a newly created file.

#![allow(
    unsafe_code,
    reason = "Win32 handle-based security and rename require native FFI"
)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{self, null_mut};
use std::sync::atomic::Ordering;

use nasone_core::error::NasError;
use nasone_core::token::{KEY_LEN, TokenKey};
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    AclSizeInformation, AddAccessAllowedAceEx, CopySid, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsValidAcl, IsValidSid,
    OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SECURITY_MAX_SID_SIZE, SID, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_RENAME_INFO, FILE_RENAME_INFO_0, FILE_SHARE_READ,
    FileDispositionInfo, FileRenameInfo, GetVolumeInformationByHandleW, READ_CONTROL,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{KEY_FILE, NEXT_KEY_FILE, key_unprotected, platform_not_verified};
use crate::files::{FileKind, NEXT_TEMP, check_kind};

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;

// Win32 SDK constants. Keeping these values here avoids an extra
// Win32_System_SystemServices feature solely for three constants.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const FILE_PERSISTENT_ACLS: u32 = 0x8;
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
const SID_WORDS: usize = (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u32>());
const GENERATION_BYTES: usize = size_of::<u64>();
const KEY_FILE_BYTES: u64 = (GENERATION_BYTES + KEY_LEN) as u64;

struct Sid([u32; SID_WORDS]);

impl Sid {
    fn as_ptr(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    fn current_user() -> Result<Self, NasError> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the process pseudo-handle is valid and token is writable.
        check_win32(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            "query the process token",
        )?;
        // SAFETY: the successful call returned a new owned token handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        const WORDS: usize =
            (size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>());
        let mut storage = [0usize; WORDS];
        let mut bytes = 0;
        // SAFETY: storage is aligned for TOKEN_USER and has room for a full SID.
        check_win32(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    storage.as_mut_ptr().cast(),
                    size_of_val(&storage) as u32,
                    &mut bytes,
                )
            },
            "read the process user SID",
        )?;
        let mut sid = Self([0; SID_WORDS]);
        // SAFETY: a successful TokenUser query initialized the header and
        // points its SID into live storage. The destination has maximum SID size.
        check_win32(
            unsafe {
                let source = (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid;
                CopySid(SECURITY_MAX_SID_SIZE, sid.0.as_mut_ptr().cast(), source)
            },
            "copy the process user SID",
        )?;
        Ok(sid)
    }

    fn known(kind: WELL_KNOWN_SID_TYPE) -> Result<Self, NasError> {
        let mut sid = Self([0; SID_WORDS]);
        let mut bytes = SECURITY_MAX_SID_SIZE;
        // SAFETY: the buffer is writable, aligned and sized for any SID.
        check_win32(
            unsafe { CreateWellKnownSid(kind, null_mut(), sid.0.as_mut_ptr().cast(), &mut bytes) },
            "construct a well-known SID",
        )?;
        Ok(sid)
    }
}

struct Trustees {
    user: Sid,
    system: Sid,
}

impl Trustees {
    fn current() -> Result<Self, NasError> {
        Ok(Self {
            user: Sid::current_user()?,
            system: Sid::known(WinLocalSystemSid)?,
        })
    }
}

struct SecurityDescriptor(*mut c_void);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: GetSecurityInfo returned this allocation for LocalFree.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn check_win32(success: i32, action: &str) -> Result<(), NasError> {
    if success == 0 {
        Err(key_unprotected(format_args!(
            "could not {action}: {}",
            io::Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

fn check_volume(file: &File) -> Result<(), NasError> {
    let mut flags = 0;
    let mut filesystem = [0_u16; 32];
    // SAFETY: the file handle is live and the two non-null outputs are writable.
    check_win32(
        unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            )
        },
        "verify the key volume",
    )?;
    let filesystem = filesystem
        .split(|unit| *unit == 0)
        .next()
        .unwrap_or_default();
    check_volume_attributes(flags, filesystem)
}

fn check_volume_attributes(flags: u32, filesystem: &[u16]) -> Result<(), NasError> {
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(key_unprotected(
            "the filesystem does not support persistent ACLs",
        ));
    }
    if filesystem != [b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16] {
        return Err(platform_not_verified());
    }
    Ok(())
}

fn check_file_kind(file: &File, path: &Path) -> Result<(), NasError> {
    let metadata = file.metadata().map_err(key_unprotected)?;
    check_kind(path, &metadata, FileKind::Regular).map_err(|error| key_unprotected(error.message))
}

fn verify(file: &File, path: &Path, trustees: &Trustees) -> Result<(), NasError> {
    check_file_kind(file, path)?;
    check_volume(file)?;
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the file handle has READ_CONTROL, all outputs remain live, and
    // the returned owner and ACL pointers are borrowed from descriptor.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(key_unprotected(io::Error::from_raw_os_error(status as i32)));
    }
    let descriptor = SecurityDescriptor(descriptor);
    if descriptor.0.is_null() || owner.is_null() || dacl.is_null() {
        return Err(key_unprotected("the file has no explicit owner or DACL"));
    }
    // SAFETY: owner points into the live descriptor, and the process SID was
    // copied into owned, aligned storage.
    if unsafe { EqualSid(owner, trustees.user.as_ptr()) } == 0 {
        return Err(key_unprotected("the file is owned by a different user SID"));
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: descriptor is a live Win32 security descriptor with valid outputs.
    check_win32(
        unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) },
        "read the DACL protection flags",
    )?;
    if control & SE_DACL_PROTECTED == 0 {
        return Err(key_unprotected("the DACL inherits permissions"));
    }

    let mut size = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl is inside the live Win32 descriptor. The validity check
    // must succeed before querying its ACEs or reading their bytes.
    check_win32(unsafe { IsValidAcl(dacl) }, "validate the DACL")?;
    // SAFETY: size is a writable result of the exact requested class.
    check_win32(
        unsafe {
            GetAclInformation(
                dacl,
                (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        },
        "inspect the DACL",
    )?;
    let mut grants_owner = false;
    for index in 0..size.AceCount {
        let mut ace = null_mut();
        // SAFETY: dacl is valid and index is strictly below its reported count.
        check_win32(
            unsafe { GetAce(dacl, index, &mut ace) },
            "inspect a DACL entry",
        )?;
        grants_owner |= verify_ace(ace, trustees)?;
    }
    if !grants_owner {
        return Err(key_unprotected(
            "the DACL does not grant access to the owner SID",
        ));
    }
    Ok(())
}

fn verify_ace(ace: *mut c_void, trustees: &Trustees) -> Result<bool, NasError> {
    if ace.is_null() {
        return Err(key_unprotected("the DACL contains an invalid entry"));
    }
    // SAFETY: the pointer is from GetAce on an IsValidAcl-checked DACL, so
    // the fixed ACE header belongs to the live descriptor.
    let header = unsafe { &*ace.cast::<ACE_HEADER>() };
    if header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceFlags != 0 {
        return Err(key_unprotected(
            "the DACL contains an inherited or unsupported entry",
        ));
    }
    let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    let sid_header = offset_of!(SID, SubAuthority);
    let ace_bytes = usize::from(header.AceSize);
    if ace_bytes < sid_offset + sid_header {
        return Err(key_unprotected("the DACL contains a truncated SID"));
    }
    // SAFETY: the length check covers the entire fixed SID header,
    // including SubAuthorityCount, before the variable length is consumed.
    let (sid, sub_authorities) = unsafe {
        let sid = ace.cast::<u8>().add(sid_offset);
        let count = sid.add(offset_of!(SID, SubAuthorityCount)).read();
        (sid, count)
    };
    if ace_bytes != sid_offset + sid_header + usize::from(sub_authorities) * size_of::<u32>() {
        return Err(key_unprotected("a SID extends outside its DACL entry"));
    }
    let sid = sid.cast();
    // SAFETY: sid is aligned inside the ACE and all sub-authorities are in the
    // validated allocation.
    check_win32(unsafe { IsValidSid(sid) }, "validate a DACL entry SID")?;
    // SAFETY: both sides of each comparison are valid, live SIDs.
    let owner = unsafe { EqualSid(sid, trustees.user.as_ptr()) } != 0;
    // SAFETY: the same validated SID and the owned LocalSystem SID are live.
    if !owner && unsafe { EqualSid(sid, trustees.system.as_ptr()) } == 0 {
        return Err(key_unprotected("the DACL grants access to another SID"));
    }
    Ok(owner)
}

struct AccessList(Vec<u32>);

impl AccessList {
    fn new(entries: usize) -> Result<Self, NasError> {
        let bytes = size_of::<ACL>()
            + entries * (offset_of!(ACCESS_ALLOWED_ACE, SidStart) + SECURITY_MAX_SID_SIZE as usize);
        let mut buffer = vec![0u32; bytes.div_ceil(size_of::<u32>())];
        // SAFETY: buffer is writable, DWORD-aligned and sized for its ACL.
        check_win32(
            unsafe {
                InitializeAcl(
                    buffer.as_mut_ptr().cast(),
                    size_of_val(buffer.as_slice()) as u32,
                    ACL_REVISION,
                )
            },
            "initialize a DACL",
        )?;
        Ok(Self(buffer))
    }

    fn allow(&mut self, sid: &Sid, rights: u32, flags: ACE_FLAGS) -> Result<(), NasError> {
        // SAFETY: the buffer holds an initialized writable ACL and the SID is
        // valid for the duration of the call.
        check_win32(
            unsafe {
                AddAccessAllowedAceEx(
                    self.0.as_mut_ptr().cast(),
                    ACL_REVISION,
                    flags,
                    rights,
                    sid.as_ptr(),
                )
            },
            "grant DACL access",
        )
    }

    fn as_ptr(&self) -> *const ACL {
        self.0.as_ptr().cast()
    }
}

fn create_temporary(destination: &Path, trustees: &Trustees) -> Result<(File, PathBuf), NasError> {
    let mut acl = AccessList::new(2)?;
    acl.allow(&trustees.user, FILE_ALL_ACCESS, 0)?;
    acl.allow(&trustees.system, FILE_ALL_ACCESS, 0)?;
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let descriptor = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast();
    // SAFETY: descriptor points to an aligned SECURITY_DESCRIPTOR. SID and
    // ACL stay live until CreateFileW has copied the security attributes.
    let protected = unsafe {
        InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorOwner(descriptor, trustees.user.as_ptr(), 0) != 0
            && SetSecurityDescriptorDacl(descriptor, 1, acl.as_ptr(), 0) != 0
            && SetSecurityDescriptorControl(descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
    };
    check_win32(
        i32::from(protected),
        "build a protected security descriptor",
    )?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    for _ in 0..32 {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary =
            destination.with_file_name(format!(".token-key-{}-{id}.tmp", std::process::id()));
        let path = wide_path(&temporary)?;
        // SAFETY: path is NUL-terminated and attributes reference the live
        // descriptor, ACL and owner. CREATE_NEW cannot open a pre-existing file.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: this is the newly owned handle returned by CreateFileW.
            return Ok((unsafe { File::from_raw_handle(handle) }, temporary));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(key_unprotected(error));
        }
    }
    Err(key_unprotected(
        "could not create an exclusive temporary key file",
    ))
}

fn open(path: &Path, access: u32, share_mode: u32) -> Result<Option<File>, NasError> {
    let result = OpenOptions::new()
        .read(true)
        .access_mode(access)
        .share_mode(share_mode)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path);
    match result {
        Ok(file) => {
            check_file_kind(&file, path)?;
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(key_unprotected(error)),
    }
}

fn read_generation(file: &mut File) -> Result<u64, NasError> {
    if file.metadata().map_err(key_unprotected)?.len() != KEY_FILE_BYTES {
        return Err(key_unprotected("the key file has an invalid length"));
    }
    let mut generation = [0; GENERATION_BYTES];
    file.read_exact(&mut generation).map_err(key_unprotected)?;
    Ok(u64::from_le_bytes(generation))
}

pub(super) fn load(path: &Path) -> Result<Option<TokenKey>, NasError> {
    let Some(mut file) = open(path, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ)? else {
        return Ok(None);
    };
    verify(&file, path, &Trustees::current()?)?;
    let generation = read_generation(&mut file)?;
    let mut secret = [0; KEY_LEN];
    file.read_exact(&mut secret).map_err(key_unprotected)?;
    Ok(Some(TokenKey::new(generation, secret)))
}

fn create_at(destination: &Path, generation: u64) -> Result<File, NasError> {
    let trustees = Trustees::current()?;
    let (mut file, temporary) = create_temporary(destination, &trustees)?;
    let result = (|| {
        verify(&file, &temporary, &trustees)?;
        let key = TokenKey::generate(generation)?;
        file.write_all(&generation.to_le_bytes())
            .map_err(key_unprotected)?;
        file.write_all(key.secret()).map_err(key_unprotected)?;
        file.flush().map_err(key_unprotected)?;
        file.sync_all().map_err(key_unprotected)?;
        rename(&file, destination, false)?;
        verify(&file, destination, &trustees)
    })();
    match result {
        Ok(()) => Ok(file),
        Err(error) => Err(cleanup_created(&file, error)),
    }
}

pub(in crate::files) fn create_initial_key(
    profile: &Path,
    generation: u64,
) -> Result<(), NasError> {
    create_at(&profile.join(KEY_FILE), generation).map(drop)
}

pub(in crate::files) struct StagedKey {
    file: File,
    active: PathBuf,
}

pub(in crate::files) fn stage_key(profile: &Path, generation: u64) -> Result<StagedKey, NasError> {
    Ok(StagedKey {
        file: create_at(&profile.join(NEXT_KEY_FILE), generation)?,
        active: profile.join(KEY_FILE),
    })
}

pub(in crate::files) fn resume_staged_key(
    profile: &Path,
    expected_generation: u64,
) -> Result<Option<StagedKey>, NasError> {
    let next = profile.join(NEXT_KEY_FILE);
    let Some(mut file) = open(
        &next,
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE,
        0,
    )?
    else {
        return Ok(None);
    };
    verify(&file, &next, &Trustees::current()?)?;
    if read_generation(&mut file)? != expected_generation {
        mark_for_deletion(&file)?;
        return Ok(None);
    }
    Ok(Some(StagedKey {
        file,
        active: profile.join(KEY_FILE),
    }))
}

impl StagedKey {
    pub(in crate::files) fn activate(self) -> Result<(), NasError> {
        let trustees = Trustees::current()?;
        // A failed rename leaves the protected .next file in place so the
        // committed generation can be activated on the next rotate attempt.
        rename(&self.file, &self.active, true)?;
        verify(&self.file, &self.active, &trustees)
            .map_err(|error| cleanup_created(&self.file, error))
    }

    pub(in crate::files) fn discard(self) -> Result<(), NasError> {
        mark_for_deletion(&self.file).map_err(|error| scrub_on_failed_delete(&self.file, error))
    }
}

fn wide_path(path: &Path) -> Result<Vec<u16>, NasError> {
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if !path.is_absolute() || name.contains(&0) {
        return Err(key_unprotected(
            "the key path is not an absolute Windows path",
        ));
    }
    name.push(0);
    Ok(name)
}

fn rename(file: &File, destination: &Path, replace: bool) -> Result<(), NasError> {
    let path = wide_path(destination)?;
    let byte_len = (path.len() - 1) * size_of::<u16>();
    let bytes = offset_of!(FILE_RENAME_INFO, FileName) + size_of_val(path.as_slice());
    let mut storage = vec![
        0usize;
        bytes
            .max(size_of::<FILE_RENAME_INFO>())
            .div_ceil(size_of::<usize>())
    ];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: storage has the native alignment and room for the header and
    // the complete UTF-16 path. Only the initialized prefix is passed to FFI.
    check_win32(
        unsafe {
            ptr::addr_of_mut!((*info).Anonymous).write(FILE_RENAME_INFO_0 {
                Flags: u32::from(replace),
            });
            ptr::addr_of_mut!((*info).RootDirectory).write(null_mut());
            ptr::addr_of_mut!((*info).FileNameLength).write(byte_len as u32);
            ptr::copy_nonoverlapping(
                path.as_ptr(),
                ptr::addr_of_mut!((*info).FileName).cast(),
                path.len(),
            );
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                info.cast(),
                bytes as u32,
            )
        },
        "publish the key file",
    )
}

fn mark_for_deletion(file: &File) -> Result<(), NasError> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the live handle carries DELETE access and the input buffer is a
    // FILE_DISPOSITION_INFO. Deletion applies to this handle's file.
    check_win32(
        unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                size_of_val(&info) as u32,
            )
        },
        "delete the temporary key file",
    )
}

fn cleanup_created(file: &File, error: NasError) -> NasError {
    match mark_for_deletion(file) {
        Ok(()) => error,
        Err(cleanup) => error.with_detail("cleanup", scrub_on_failed_delete(file, cleanup).details),
    }
}

fn scrub_on_failed_delete(file: &File, error: NasError) -> NasError {
    // A file we created is still exclusively open. If deletion fails, remove
    // the contents before releasing the handle.
    match file.set_len(0).and_then(|()| file.sync_all()) {
        Ok(()) => error.with_detail("file_truncated", true),
        Err(truncate) => error.with_detail("truncate_error", truncate.to_string()),
    }
}
