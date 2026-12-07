use std::fs;
use std::ptr::null;

use nasone_core::error::{ErrorCode, reason};
use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::{
    CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION,
    UNPROTECTED_DACL_SECURITY_INFORMATION, WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, WRITE_DAC,
};

use super::*;
use crate::files::{key::read_token_key, test_support::Fixture};

fn set_test_dacl(path: &Path, dacl: *const ACL, flags: u32, directory: bool) {
    let file = File::options()
        .read(true)
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        })
        .open(path)
        .unwrap();
    // SAFETY: this is a test-owned handle, and dacl is null or borrowed from
    // the caller's live and initialized ACL.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | flags,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    assert_eq!(status, ERROR_SUCCESS);
}

#[test]
fn real_ntfs_creation_protects_against_parent_inheritance_and_keeps_handle_exclusive() {
    let fixture = Fixture::new("permissive");
    let trustees = Trustees::current().unwrap();
    let world = Sid::known(WinWorldSid).unwrap();
    let mut permissive = AccessList::new(3).unwrap();
    let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    permissive
        .allow(&trustees.user, FILE_ALL_ACCESS, inherit)
        .unwrap();
    permissive
        .allow(&trustees.system, FILE_ALL_ACCESS, inherit)
        .unwrap();
    permissive.allow(&world, FILE_ALL_ACCESS, inherit).unwrap();
    set_test_dacl(
        fixture.path(),
        permissive.as_ptr(),
        PROTECTED_DACL_SECURITY_INFORMATION,
        true,
    );

    let ordinary = fixture.path().join("inherited");
    fs::write(&ordinary, b"fixture").unwrap();
    let ordinary_file = File::open(&ordinary).unwrap();
    let inherited = verify(&ordinary_file, &ordinary, &trustees).unwrap_err();
    assert_eq!(inherited.reason(), Some(reason::KEY_UNPROTECTED));
    assert!(inherited.message.contains("inherits permissions"));
    drop(ordinary_file);

    let active = fixture.path().join(KEY_FILE);
    let held = create_at(&active, 1).unwrap();
    let sharing = File::open(&active).unwrap_err();
    assert_eq!(sharing.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
    drop(held);
    assert_eq!(read_token_key(fixture.path(), 1).unwrap().generation(), 1);
    assert_eq!(fs::metadata(active).unwrap().len(), KEY_FILE_BYTES);
}

#[test]
fn real_ntfs_active_readers_can_overlap_and_still_exclude_writes_and_deletion() {
    let fixture = Fixture::new("parallel-key-readers");
    create_initial_key(fixture.path(), 1).unwrap();
    let active = fixture.path().join(KEY_FILE);
    let mut first = open(&active, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ)
        .unwrap()
        .unwrap();
    verify(&first, &active, &Trustees::current().unwrap()).unwrap();
    assert_eq!(read_generation(&mut first).unwrap(), 1);

    let second = read_token_key(fixture.path(), 1).unwrap();
    assert_eq!(second.generation(), 1);
    let write = File::options().append(true).open(&active).unwrap_err();
    assert_eq!(write.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
    let delete = fs::remove_file(&active).unwrap_err();
    assert_eq!(delete.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
}

#[test]
fn real_ntfs_key_read_rejects_untrusted_sid_null_dacl_and_reenabled_inheritance() {
    let fixture = Fixture::new("edited-acl");
    create_initial_key(fixture.path(), 1).unwrap();
    let active = fixture.path().join(KEY_FILE);
    let trustees = Trustees::current().unwrap();
    let world = Sid::known(WinWorldSid).unwrap();
    let mut permissive = AccessList::new(3).unwrap();
    permissive
        .allow(&trustees.user, FILE_ALL_ACCESS, 0)
        .unwrap();
    permissive
        .allow(&trustees.system, FILE_ALL_ACCESS, 0)
        .unwrap();
    permissive.allow(&world, FILE_GENERIC_READ, 0).unwrap();

    set_test_dacl(
        &active,
        permissive.as_ptr(),
        PROTECTED_DACL_SECURITY_INFORMATION,
        false,
    );
    let wrong_sid = read_token_key(fixture.path(), 1).unwrap_err();
    assert_eq!(wrong_sid.reason(), Some(reason::KEY_UNPROTECTED));
    assert!(wrong_sid.message.contains("another SID"));
    set_test_dacl(
        &active,
        permissive.as_ptr(),
        UNPROTECTED_DACL_SECURITY_INFORMATION,
        false,
    );
    let inherited = read_token_key(fixture.path(), 1).unwrap_err();
    assert_eq!(inherited.reason(), Some(reason::KEY_UNPROTECTED));
    assert!(inherited.message.contains("inherits permissions"));
    set_test_dacl(&active, null(), PROTECTED_DACL_SECURITY_INFORMATION, false);
    let missing_dacl = read_token_key(fixture.path(), 1).unwrap_err();
    assert_eq!(missing_dacl.reason(), Some(reason::KEY_UNPROTECTED));
    assert!(missing_dacl.message.contains("no explicit owner or DACL"));
}

#[test]
fn real_ntfs_publish_error_leaves_the_existing_file_and_deletes_the_temporary_file() {
    let fixture = Fixture::new("publish-failure");
    let active = fixture.path().join(KEY_FILE);
    fs::write(&active, b"existing fixture").unwrap();
    let error = create_initial_key(fixture.path(), 1).unwrap_err();
    assert_eq!(error.reason(), Some(reason::KEY_UNPROTECTED));
    assert_eq!(fs::read(&active).unwrap(), b"existing fixture");
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
}

#[test]
fn unsupported_volume_classification_uses_injected_flags() {
    let error = check_volume_attributes(0, &[b'F' as u16, b'A' as u16, b'T' as u16]).unwrap_err();
    assert_eq!(error.code, ErrorCode::Precondition);
    assert_eq!(error.reason(), Some(reason::KEY_UNPROTECTED));
    let error = check_volume_attributes(FILE_PERSISTENT_ACLS, &[]).unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(error.reason(), Some(reason::PLATFORM_NOT_VERIFIED));
}
