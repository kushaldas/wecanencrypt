//! KeyStore integration tests.
//!
//! These tests require the `keystore` feature to be enabled.

#![cfg(feature = "keystore")]

use std::path::PathBuf;
use tempfile::tempdir;
use wecanencrypt::{
    add_uid, create_key, create_key_simple, decrypt_bytes_from_store, encrypt_bytes_from_store,
    encrypt_bytes_to_multiple_from_store, get_pub_key, parse_key_bytes, revoke_uid,
    sign_bytes_detached, sign_bytes_detached_from_store, update_password,
    verify_bytes_detached_from_store, CipherSuite, KeyStore, SubkeyFlags,
};

const TEST_PASSWORD: &str = "test-password-123";

/// Base path for test files.
fn test_files_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("files")
}

fn store_dir() -> PathBuf {
    test_files_dir().join("store")
}

fn read_file(path: &PathBuf) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|_| panic!("Failed to read file: {:?}", path))
}

fn create_test_key(uid: &str) -> (Vec<u8>, String) {
    let key = create_key_simple(TEST_PASSWORD, &[uid]).unwrap();
    (key.secret_key.to_vec(), key.fingerprint)
}

#[test]
fn test_keystore_create() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();
    assert!(db_path.exists());
    drop(store);
}

#[test]
fn test_keystore_import_and_export_key() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create and import a key
    let (secret_key, fingerprint) = create_test_key("Test <test@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();

    store.import_key(public_key.as_bytes()).unwrap();

    // Retrieve by fingerprint
    let retrieved = store.export_key(&fingerprint).unwrap();
    assert!(!retrieved.is_empty());

    let info = parse_key_bytes(&retrieved, true).unwrap();
    assert_eq!(info.fingerprint, fingerprint);
}

#[test]
fn test_keystore_import_secret_key() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Secret <secret@example.com>");

    store.import_key(&secret_key).unwrap();

    let retrieved = store.export_key(&fingerprint).unwrap();
    let info = parse_key_bytes(&retrieved, true).unwrap();

    // Should preserve secret key material
    assert!(info.is_secret);
}

#[test]
fn test_keystore_contains() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Test <test@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();

    // Not in store yet
    assert!(!store.contains(&fingerprint).unwrap());

    // Import
    store.import_key(public_key.as_bytes()).unwrap();

    // Now it should be in store
    assert!(store.contains(&fingerprint).unwrap());

    // Nonexistent key
    assert!(!store
        .contains("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF")
        .unwrap());
}

#[test]
fn test_keystore_delete_key() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Delete <delete@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();

    store.import_key(public_key.as_bytes()).unwrap();

    // Verify it exists
    assert!(store.contains(&fingerprint).unwrap());

    // Delete
    store.delete_key(&fingerprint).unwrap();

    // Verify it's gone
    assert!(!store.contains(&fingerprint).unwrap());
}

#[test]
fn test_keystore_list_keys() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import multiple keys
    let (key1, fp1) = create_test_key("User1 <user1@example.com>");
    let (key2, fp2) = create_test_key("User2 <user2@example.com>");
    let (key3, fp3) = create_test_key("User3 <user3@example.com>");

    store
        .import_key(get_pub_key(&key1).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key2).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key3).unwrap().as_bytes())
        .unwrap();

    let certs = store.list_keys().unwrap();
    assert_eq!(certs.len(), 3);

    let fingerprints: Vec<_> = certs.iter().map(|c| c.fingerprint.as_str()).collect();
    assert!(fingerprints.contains(&fp1.as_str()));
    assert!(fingerprints.contains(&fp2.as_str()));
    assert!(fingerprints.contains(&fp3.as_str()));
}

#[test]
fn test_keystore_search_by_uid() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (key1, _) = create_test_key("Alice <alice@example.com>");
    let (key2, _) = create_test_key("Bob <bob@example.com>");
    let (key3, _) = create_test_key("Alice Work <alice@work.com>");

    store
        .import_key(get_pub_key(&key1).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key2).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key3).unwrap().as_bytes())
        .unwrap();

    // Search for Alice
    let results = store.search_by_uid("alice").unwrap();
    assert_eq!(results.len(), 2);

    // Search for Bob
    let results = store.search_by_uid("bob").unwrap();
    assert_eq!(results.len(), 1);

    // Search for nonexistent
    let results = store.search_by_uid("charlie").unwrap();
    assert_eq!(results.len(), 0);
}

#[test]
fn test_keystore_find_by_key_id() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("KeyID <keyid@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();

    store.import_key(public_key.as_bytes()).unwrap();

    let info = parse_key_bytes(public_key.as_bytes(), true).unwrap();
    let key_id = &info.key_id;

    // Get by key ID
    let retrieved = store.find_by_key_id(key_id).unwrap();
    assert!(retrieved.is_some());

    let key_data = retrieved.unwrap();
    let retrieved_info = parse_key_bytes(&key_data, true).unwrap();
    assert_eq!(retrieved_info.fingerprint, fingerprint);
}

#[test]
fn test_keystore_update_key() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create and import initial key
    let key = create_key_simple(TEST_PASSWORD, &["Original <original@example.com>"]).unwrap();
    store.import_key(key.secret_key.as_slice()).unwrap();

    // Add a UID to the key
    let updated_key =
        wecanencrypt::add_uid(&key.secret_key, "Added <added@example.com>", TEST_PASSWORD).unwrap();

    // Update in store
    store.update_key(&key.fingerprint, &updated_key).unwrap();

    // Retrieve and verify
    let retrieved = store.export_key(&key.fingerprint).unwrap();
    let info = parse_key_bytes(&retrieved, true).unwrap();

    assert_eq!(info.user_ids.len(), 2);
}

#[test]
fn test_keystore_persistence() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let (secret_key, fingerprint) = create_test_key("Persist <persist@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();

    // Create store, import key, close
    {
        let store = KeyStore::open(&db_path).unwrap();
        store.import_key(public_key.as_bytes()).unwrap();
    }

    // Reopen and verify data persisted
    {
        let store = KeyStore::open(&db_path).unwrap();
        assert!(store.contains(&fingerprint).unwrap());
    }
}

#[test]
fn test_keystore_import_duplicate() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, _) = create_test_key("Duplicate <dup@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();

    // Import once
    store.import_key(public_key.as_bytes()).unwrap();

    // Import again (should update, not error)
    let result = store.import_key(public_key.as_bytes());
    assert!(result.is_ok());

    // Should still have only one cert
    let certs = store.list_keys().unwrap();
    assert_eq!(certs.len(), 1);
}

#[test]
fn test_keystore_count() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    assert_eq!(store.count().unwrap(), 0);

    let (key1, _) = create_test_key("User1 <user1@example.com>");
    let (key2, _) = create_test_key("User2 <user2@example.com>");

    store
        .import_key(get_pub_key(&key1).unwrap().as_bytes())
        .unwrap();
    assert_eq!(store.count().unwrap(), 1);

    store
        .import_key(get_pub_key(&key2).unwrap().as_bytes())
        .unwrap();
    assert_eq!(store.count().unwrap(), 2);
}

#[test]
fn test_keystore_list_secret_keys() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import one secret key and one public key
    let (secret_key, _) = create_test_key("Secret <secret@example.com>");
    let (public_key_src, _) = create_test_key("Public <public@example.com>");
    let public_key = get_pub_key(&public_key_src).unwrap();

    store.import_key(&secret_key).unwrap();
    store.import_key(public_key.as_bytes()).unwrap();

    let secret_keys = store.list_secret_keys().unwrap();
    assert_eq!(secret_keys.len(), 1);
    assert!(secret_keys[0].is_secret);

    let public_keys = store.list_public_keys().unwrap();
    assert_eq!(public_keys.len(), 1);
    assert!(!public_keys[0].is_secret);
}

// =============================================================================
// Additional KeyStore Tests (matching johnnycanencrypt coverage)
// =============================================================================

#[test]
fn test_keystore_get_nonexistent_key() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Try to get a key that doesn't exist
    let result = store.export_key("A4F388BBB194925AE301F844C52B42177857DD79");
    assert!(result.is_err());
}

#[test]
fn test_keystore_delete_nonexistent_key() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Try to delete a key that doesn't exist
    let result = store.delete_key("A4F388BBB194925AE301F844C52B42177857DD79");
    assert!(result.is_err());
}

#[test]
fn test_keystore_in_memory() {
    let store = KeyStore::open_in_memory().unwrap();

    assert!(store.path().is_none());
    assert_eq!(store.count().unwrap(), 0);

    let (secret_key, fingerprint) = create_test_key("InMemory <inmemory@example.com>");
    store.import_key(&secret_key).unwrap();

    assert_eq!(store.count().unwrap(), 1);
    assert!(store.contains(&fingerprint).unwrap());
}

#[test]
fn test_keystore_search_by_email() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (key1, _) = create_test_key("Alice <alice@example.com>");
    let (key2, _) = create_test_key("Bob <bob@work.com>");
    let (key3, _) = create_test_key("Alice Work <alice@work.com>");

    store
        .import_key(get_pub_key(&key1).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key2).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key3).unwrap().as_bytes())
        .unwrap();

    // Search by exact email
    let results = store.search_by_email("alice@example.com").unwrap();
    assert_eq!(results.len(), 1);

    // Search by different email
    let results = store.search_by_email("alice@work.com").unwrap();
    assert_eq!(results.len(), 1);

    // Nonexistent email
    let results = store.search_by_email("charlie@example.com").unwrap();
    assert_eq!(results.len(), 0);
}

#[test]
fn test_keystore_export_armored() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Armored <armored@example.com>");
    store.import_key(&secret_key).unwrap();

    let armored = store.export_key_armored(&fingerprint).unwrap();

    assert!(armored.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    assert!(armored.contains("-----END PGP PUBLIC KEY BLOCK-----"));
}

#[test]
fn test_keystore_get_key_info() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Info <info@example.com>");
    store.import_key(&secret_key).unwrap();

    let info = store.get_key_info(&fingerprint).unwrap();

    assert_eq!(info.fingerprint, fingerprint);
    assert!(info.is_secret);
    assert_eq!(info.user_ids.len(), 1);
    assert!(info.user_ids[0].value.contains("info@example.com"));
}

#[test]
fn test_keystore_list_fingerprints() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (key1, fp1) = create_test_key("User1 <user1@example.com>");
    let (key2, fp2) = create_test_key("User2 <user2@example.com>");

    store
        .import_key(get_pub_key(&key1).unwrap().as_bytes())
        .unwrap();
    store
        .import_key(get_pub_key(&key2).unwrap().as_bytes())
        .unwrap();

    let fingerprints = store.list_fingerprints().unwrap();

    assert_eq!(fingerprints.len(), 2);
    assert!(fingerprints.contains(&fp1));
    assert!(fingerprints.contains(&fp2));
}

#[test]
fn test_keystore_import_from_file() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import from fixture file
    let key_path = store_dir().join("public.asc");
    let fingerprint = store.import_key_file(&key_path).unwrap();

    assert!(!fingerprint.is_empty());
    assert!(store.contains(&fingerprint).unwrap());
}

#[test]
fn test_keystore_password_change() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Password <password@example.com>");
    store.import_key(&secret_key).unwrap();

    // Change password
    let key_data = store.export_key(&fingerprint).unwrap();
    let new_password = "new-password-456";
    let updated_key = update_password(&key_data, TEST_PASSWORD, new_password).unwrap();

    // Update in store
    store.update_key(&fingerprint, &updated_key).unwrap();

    // Verify new password works for signing
    let updated_key = store.export_key(&fingerprint).unwrap();
    let signature = sign_bytes_detached(&updated_key, b"test data", new_password).unwrap();
    assert!(signature.contains("-----BEGIN PGP SIGNATURE-----"));

    // Old password should fail
    let result = sign_bytes_detached(&updated_key, b"test data", TEST_PASSWORD);
    assert!(result.is_err());
}

#[test]
fn test_keystore_encrypt_decrypt_multiple_recipients() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create two keys
    let (key1, fp1) = create_test_key("Recipient1 <r1@example.com>");
    let (key2, fp2) = create_test_key("Recipient2 <r2@example.com>");

    store.import_key(&key1).unwrap();
    store.import_key(&key2).unwrap();

    let message = b"Message for multiple recipients";

    // Encrypt to both
    let ciphertext =
        encrypt_bytes_to_multiple_from_store(&store, &[&fp1, &fp2], message, true).unwrap();

    // Both should be able to decrypt
    let decrypted1 = decrypt_bytes_from_store(&store, &fp1, &ciphertext, TEST_PASSWORD).unwrap();
    let decrypted2 = decrypt_bytes_from_store(&store, &fp2, &ciphertext, TEST_PASSWORD).unwrap();

    assert_eq!(decrypted1, message);
    assert_eq!(decrypted2, message);
}

#[test]
fn test_keystore_sign_verify_wrong_data_fails() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Signer <signer@example.com>");
    store.import_key(&secret_key).unwrap();

    // Sign some data
    let signature =
        sign_bytes_detached_from_store(&store, &fingerprint, b"original data", TEST_PASSWORD)
            .unwrap();

    // Verify with correct data - should pass
    let valid = verify_bytes_detached_from_store(
        &store,
        &fingerprint,
        b"original data",
        signature.as_bytes(),
    )
    .unwrap();
    assert!(valid);

    // Verify with wrong data - should fail
    let valid = verify_bytes_detached_from_store(
        &store,
        &fingerprint,
        b"modified data",
        signature.as_bytes(),
    )
    .unwrap();
    assert!(!valid);
}

#[test]
fn test_keystore_add_and_revoke_uid() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Original <original@example.com>");
    store.import_key(&secret_key).unwrap();

    // Add a UID
    let key_data = store.export_key(&fingerprint).unwrap();
    let with_new_uid = add_uid(&key_data, "Added <added@example.com>", TEST_PASSWORD).unwrap();
    store.update_key(&fingerprint, &with_new_uid).unwrap();

    // Verify UID was added
    let info = store.get_key_info(&fingerprint).unwrap();
    assert_eq!(info.user_ids.len(), 2);

    // Revoke the added UID
    let updated_key = store.export_key(&fingerprint).unwrap();
    let with_revoked =
        revoke_uid(&updated_key, "Added <added@example.com>", TEST_PASSWORD).unwrap();
    store.update_key(&fingerprint, &with_revoked).unwrap();

    // UID count stays same (revoked UIDs still present)
    let info = store.get_key_info(&fingerprint).unwrap();
    assert!(!info.user_ids.is_empty());
}

#[test]
fn test_keystore_add_uid_to_public_key_fails() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import public key only
    let (secret_key, fingerprint) = create_test_key("Public <public@example.com>");
    let public_key = get_pub_key(&secret_key).unwrap();
    store.import_key(public_key.as_bytes()).unwrap();

    // Try to add UID - should fail because it's a public key
    let key_data = store.export_key(&fingerprint).unwrap();
    let result = add_uid(&key_data, "New <new@example.com>", TEST_PASSWORD);
    assert!(result.is_err());
}

#[test]
fn test_keystore_key_without_uid_fails() {
    // Note: Unlike johnnycanencrypt, our implementation requires at least one UID
    // for key creation. This is a design decision for better key identification.

    // Attempt to create key without UID - should fail
    let result = create_key(
        TEST_PASSWORD,
        &[], // Empty UIDs
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    );

    assert!(result.is_err());
}

#[test]
fn test_keystore_key_with_multiple_uids() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create key with multiple UIDs
    let uids = &[
        "Primary <primary@example.com>",
        "secondary@example.com",
        "Another Name",
    ];
    let key = create_key_simple(TEST_PASSWORD, uids).unwrap();

    store.import_key(&key.secret_key).unwrap();

    let info = store.get_key_info(&key.fingerprint).unwrap();
    assert_eq!(info.user_ids.len(), 3);

    // Search should find by any UID
    let results = store.search_by_uid("primary").unwrap();
    assert_eq!(results.len(), 1);

    let results = store.search_by_uid("secondary").unwrap();
    assert_eq!(results.len(), 1);

    let results = store.search_by_uid("Another").unwrap();
    assert_eq!(results.len(), 1);
}

#[test]
fn test_keystore_creation_expiration_times() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import Kushal's key with known creation/expiration times
    let key_path = store_dir().join("pgp_keys.asc");
    let fingerprint = store.import_key_file(&key_path).unwrap();

    let info = store.get_key_info(&fingerprint).unwrap();

    // Verify creation time exists (it's always set, not optional)
    // Kushal's key was created on 2017-10-17
    assert!(
        info.creation_time
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .year()
            == 2017
    );

    // This key has an expiration time (2020-10-16)
    assert!(info.expiration_time.is_some());
    let exp = info.expiration_time.unwrap();
    assert!(exp.to_zoned_datetime(jiff::tz::TimeZone::UTC).year() == 2020);
}

#[test]
fn test_keystore_encrypt_decrypt_from_store() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fingerprint) = create_test_key("Store <store@example.com>");
    store.import_key(&secret_key).unwrap();

    let message = b"Secret message via store";

    // Encrypt using store helper
    let ciphertext = encrypt_bytes_from_store(&store, &fingerprint, message, true).unwrap();
    assert!(String::from_utf8_lossy(&ciphertext).starts_with("-----BEGIN PGP MESSAGE-----"));

    // Decrypt using store helper
    let decrypted =
        decrypt_bytes_from_store(&store, &fingerprint, &ciphertext, TEST_PASSWORD).unwrap();
    assert_eq!(decrypted, message);
}

#[test]
fn test_keystore_with_fixture_files() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import multiple fixture files
    let files = [
        store_dir().join("public.asc"),
        store_dir().join("hellopublic.asc"),
        store_dir().join("pgp_keys.asc"),
    ];

    for path in &files {
        store.import_key_file(path).unwrap();
    }

    assert_eq!(store.count().unwrap(), 3);

    // List and verify
    let certs = store.list_keys().unwrap();
    assert_eq!(certs.len(), 3);
}

#[test]
fn test_keystore_update_key_merges_correctly() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import old key
    let old_key_path = store_dir().join("pgp_keys.asc");
    let fingerprint = store.import_key_file(&old_key_path).unwrap();

    let old_info = store.get_key_info(&fingerprint).unwrap();

    // Import updated key (should merge/update)
    let new_key_path = store_dir().join("kushal_updated_key.asc");
    let new_key_data = read_file(&new_key_path);
    store.update_key(&fingerprint, &new_key_data).unwrap();

    let new_info = store.get_key_info(&fingerprint).unwrap();

    // The updated key should have more UIDs or different expiration
    // Just verify the update succeeded
    assert_eq!(new_info.fingerprint, old_info.fingerprint);
}

// =============================================================================
// File-Based Store Operations Tests
// =============================================================================

#[test]
fn test_keystore_encrypt_decrypt_file() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create and import a key
    let (secret_key, fingerprint) = create_test_key("FileTest <filetest@example.com>");
    store.import_key(&secret_key).unwrap();

    // Create a test file
    let input_path = dir.path().join("input.txt");
    let encrypted_path = dir.path().join("encrypted.gpg");
    let decrypted_path = dir.path().join("decrypted.txt");

    std::fs::write(&input_path, b"Test data for file encryption").unwrap();

    // Encrypt file
    wecanencrypt::encrypt_file_from_store(&store, &fingerprint, &input_path, &encrypted_path, true)
        .unwrap();

    assert!(encrypted_path.exists());

    // Decrypt file
    wecanencrypt::decrypt_file_from_store(
        &store,
        &fingerprint,
        &encrypted_path,
        &decrypted_path,
        TEST_PASSWORD,
    )
    .unwrap();

    // Verify content matches
    let decrypted = std::fs::read(&decrypted_path).unwrap();
    assert_eq!(decrypted, b"Test data for file encryption");
}

#[test]
fn test_keystore_sign_verify_file_detached() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create and import a key
    let (secret_key, fingerprint) = create_test_key("SignFile <signfile@example.com>");
    store.import_key(&secret_key).unwrap();

    // Create a test file
    let data_path = dir.path().join("data.txt");
    let sig_path = dir.path().join("data.txt.sig");

    std::fs::write(&data_path, b"Data to be signed").unwrap();

    // Sign file
    let signature = wecanencrypt::sign_file_detached_from_store(
        &store,
        &fingerprint,
        &data_path,
        TEST_PASSWORD,
    )
    .unwrap();

    assert!(signature.starts_with("-----BEGIN PGP SIGNATURE-----"));

    // Write signature to file
    std::fs::write(&sig_path, signature.as_bytes()).unwrap();

    // Verify
    let valid =
        wecanencrypt::verify_file_detached_from_store(&store, &fingerprint, &data_path, &sig_path)
            .unwrap();

    assert!(valid);
}

#[test]
fn test_keystore_encrypt_file_multiple_recipients() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Create two keys
    let (key1, fp1) = create_test_key("Recipient1 <r1@example.com>");
    let (key2, fp2) = create_test_key("Recipient2 <r2@example.com>");

    store.import_key(&key1).unwrap();
    store.import_key(&key2).unwrap();

    // Create a test file
    let input_path = dir.path().join("input.txt");
    let encrypted_path = dir.path().join("encrypted.gpg");
    let decrypted1_path = dir.path().join("decrypted1.txt");
    let decrypted2_path = dir.path().join("decrypted2.txt");

    std::fs::write(&input_path, b"Multi-recipient test").unwrap();

    // Encrypt to both recipients
    wecanencrypt::encrypt_file_to_multiple_from_store(
        &store,
        &[&fp1, &fp2],
        &input_path,
        &encrypted_path,
        true,
    )
    .unwrap();

    // Both should be able to decrypt
    wecanencrypt::decrypt_file_from_store(
        &store,
        &fp1,
        &encrypted_path,
        &decrypted1_path,
        TEST_PASSWORD,
    )
    .unwrap();

    wecanencrypt::decrypt_file_from_store(
        &store,
        &fp2,
        &encrypted_path,
        &decrypted2_path,
        TEST_PASSWORD,
    )
    .unwrap();

    // Verify both got the same content
    let decrypted1 = std::fs::read(&decrypted1_path).unwrap();
    let decrypted2 = std::fs::read(&decrypted2_path).unwrap();
    assert_eq!(decrypted1, b"Multi-recipient test");
    assert_eq!(decrypted2, b"Multi-recipient test");
}

// =============================================================================
// Schema Upgrade Tests
// =============================================================================

#[test]
fn test_keystore_schema_upgrade() {
    let dir = tempdir().unwrap();

    // Copy the old database from fixtures (same as Python test)
    let old_db_path = store_dir().join("oldjce.db");
    let new_db_path = dir.path().join("jce.db");
    std::fs::copy(&old_db_path, &new_db_path).unwrap();

    // Open with KeyStore which should trigger migration
    let store = KeyStore::open(&new_db_path).unwrap();

    // Verify the store works after upgrade
    // The old database should have keys that are now accessible
    let certs = store.list_keys().unwrap();
    let count = store.count().unwrap();

    // Verify count matches list length (store is consistent after upgrade)
    assert_eq!(certs.len(), count);
}

/// A build without PQC cannot verify the RFC 9980 Appendix A.3 primary.
/// The upgrade must leave enough information for a later build to retry.
#[cfg(not(feature = "pqc"))]
#[test]
fn v6_upgrade_defers_unsupported_pqc_expiry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("store.db");
    let fp = "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F";
    let cached = "2030-01-01T00:00:00Z";
    {
        drop(KeyStore::open(&path).unwrap());
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "DROP TABLE IF EXISTS pending_v6_expirations;
             DROP TABLE v6_expirations;
             UPDATE schema_version SET version = 20260421;",
        )
        .unwrap();
        db.execute(
            "INSERT INTO keys (fingerprint, key_data, is_secret, expiration_time)
             VALUES (?1, ?2, 1, ?3)",
            rusqlite::params![
                fp,
                include_bytes!("files/rfc9980/a3-secret.asc").as_slice(),
                cached
            ],
        )
        .unwrap();
    }

    for _ in 0..2 {
        let store = KeyStore::open(&path).unwrap();
        let summary = store.get_key_summary(fp).unwrap();
        assert_eq!(summary.expiration_time, Some(cached.parse().unwrap()));
        let db = rusqlite::Connection::open(&path).unwrap();
        let pending: String = db
            .query_row(
                "SELECT fingerprint FROM pending_v6_expirations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pending, fp);
    }
}

/// Port of JCE test_keystore.py::test_keystore_keyids
#[test]
fn test_keystore_keyids() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import Kushal's updated key
    let key_path = store_dir().join("kushal_updated_key.asc");
    let fp = store.import_key_file(&key_path).unwrap();

    // Verify key_id is the last 16 hex chars of the fingerprint
    let info = store.get_key_info(&fp).unwrap();
    assert_eq!(info.key_id, "D8219C8C43F6C5E1");
}

/// Port of JCE test_keystore.py::test_key_deletion_cleanup
#[test]
fn test_keystore_deletion_cleans_subkeys() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");

    let store = KeyStore::open(&db_path).unwrap();

    // Import a key with subkeys
    let key_path = store_dir().join("public.asc");
    let key_data = read_file(&key_path);
    let fp = store.import_key(&key_data).unwrap();

    // Verify the key is there
    assert!(store.contains(&fp).unwrap());
    let info = store.get_key_info(&fp).unwrap();
    assert!(!info.subkeys.is_empty(), "Key should have subkeys");

    // Delete the key
    store.delete_key(&fp).unwrap();

    // Verify the key is gone
    assert!(!store.contains(&fp).unwrap());

    // The store should have no keys at all
    assert_eq!(store.count().unwrap(), 0);
}

#[test]
fn test_keystore_save_and_get_card_keys() {
    let store = KeyStore::open_in_memory().unwrap();

    // Import a key first (card_keys has FK to certificates)
    let key_path = store_dir().join("public.asc");
    let key_data = read_file(&key_path);
    let fp = store.import_key(&key_data).unwrap();

    // Save card-key associations
    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "signature",
            "aabbccdd",
        )
        .unwrap();
    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "encryption",
            "eeff0011",
        )
        .unwrap();
    store
        .save_card_key(
            &fp,
            "0006:99999999",
            "99999999",
            Some("Yubico AB"),
            "signature",
            "22334455",
        )
        .unwrap();

    // Retrieve card keys for this certificate
    let card_keys = store.get_card_keys(&fp).unwrap();
    assert_eq!(card_keys.len(), 3);

    // Results ordered by card_ident, slot - "encryption" < "signature" alphabetically
    let first = &card_keys[0];
    assert_eq!(first.card_ident, "0006:12345678");
    assert_eq!(first.card_serial, "12345678");
    assert_eq!(first.card_manufacturer, Some("Yubico AB".to_string()));
    assert_eq!(first.slot, "encryption");
    assert_eq!(first.slot_fingerprint, "eeff0011");
}

#[test]
fn test_keystore_card_keys_replace_on_duplicate() {
    let store = KeyStore::open_in_memory().unwrap();

    let key_path = store_dir().join("public.asc");
    let key_data = read_file(&key_path);
    let fp = store.import_key(&key_data).unwrap();

    // Save a card-key association
    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "signature",
            "aabbccdd",
        )
        .unwrap();

    // Save again with same card_ident+slot - should replace
    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "signature",
            "newfingerprint",
        )
        .unwrap();

    let card_keys = store.get_card_keys(&fp).unwrap();
    assert_eq!(card_keys.len(), 1);
    assert_eq!(card_keys[0].slot_fingerprint, "newfingerprint");
}

#[test]
fn test_keystore_remove_card_keys_for_card() {
    let store = KeyStore::open_in_memory().unwrap();

    let key_path = store_dir().join("public.asc");
    let key_data = read_file(&key_path);
    let fp = store.import_key(&key_data).unwrap();

    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "signature",
            "aabbccdd",
        )
        .unwrap();
    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "encryption",
            "eeff0011",
        )
        .unwrap();
    store
        .save_card_key(
            &fp,
            "0006:99999999",
            "99999999",
            Some("Yubico AB"),
            "signature",
            "22334455",
        )
        .unwrap();

    // Remove all associations for the first card
    store.remove_card_keys_for_card("0006:12345678").unwrap();

    let card_keys = store.get_card_keys(&fp).unwrap();
    assert_eq!(card_keys.len(), 1);
    assert_eq!(card_keys[0].card_ident, "0006:99999999");
}

#[test]
fn test_keystore_card_keys_cascade_delete() {
    let store = KeyStore::open_in_memory().unwrap();

    let key_path = store_dir().join("public.asc");
    let key_data = read_file(&key_path);
    let fp = store.import_key(&key_data).unwrap();

    store
        .save_card_key(
            &fp,
            "0006:12345678",
            "12345678",
            Some("Yubico AB"),
            "signature",
            "aabbccdd",
        )
        .unwrap();

    // Delete the certificate - card_keys should cascade
    store.delete_key(&fp).unwrap();

    // Re-import the key and check card_keys are gone
    let fp2 = store.import_key(&key_data).unwrap();
    let card_keys = store.get_card_keys(&fp2).unwrap();
    assert_eq!(card_keys.len(), 0);
}

#[test]
fn test_keystore_card_keys_empty_result() {
    let store = KeyStore::open_in_memory().unwrap();

    let key_path = store_dir().join("public.asc");
    let key_data = read_file(&key_path);
    let fp = store.import_key(&key_data).unwrap();

    // No card keys saved - should return empty
    let card_keys = store.get_card_keys(&fp).unwrap();
    assert!(card_keys.is_empty());
}

#[test]
fn test_keystore_bad_path() {
    // Opening a keystore in a nonexistent directory should fail
    let result = KeyStore::open("/nonexistent/path/to/database.db");
    assert!(result.is_err());
}

#[test]
fn test_keystore_encrypt_bytes_to_file() {
    use wecanencrypt::decrypt_bytes_from_store;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let encrypted_path = dir.path().join("encrypted.pgp");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key, fp) = create_test_key("FileEnc <fileenc@example.com>");
    store.import_key(&secret_key).unwrap();

    // Encrypt bytes and write to file
    let plaintext = b"Bytes to file encryption test";
    let ciphertext = wecanencrypt::encrypt_bytes_from_store(&store, &fp, plaintext, true).unwrap();
    std::fs::write(&encrypted_path, &ciphertext).unwrap();

    // Read back and decrypt
    let encrypted_data = std::fs::read(&encrypted_path).unwrap();
    let decrypted = decrypt_bytes_from_store(&store, &fp, &encrypted_data, TEST_PASSWORD).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_keystore_encrypt_bytes_to_file_multiple_recipients() {
    use wecanencrypt::decrypt_bytes_from_store;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let encrypted_path = dir.path().join("encrypted.pgp");

    let store = KeyStore::open(&db_path).unwrap();

    let (secret_key1, fp1) = create_test_key("Multi1 <multi1@example.com>");
    let (secret_key2, fp2) = create_test_key("Multi2 <multi2@example.com>");
    store.import_key(&secret_key1).unwrap();
    store.import_key(&secret_key2).unwrap();

    // Encrypt bytes for both recipients and write to file
    let plaintext = b"Multi-recipient bytes to file";
    let ciphertext = wecanencrypt::encrypt_bytes_to_multiple_from_store(
        &store,
        &[fp1.as_str(), fp2.as_str()],
        plaintext,
        true,
    )
    .unwrap();
    std::fs::write(&encrypted_path, &ciphertext).unwrap();

    // Both recipients can decrypt from file
    let encrypted_data = std::fs::read(&encrypted_path).unwrap();
    let decrypted1 =
        decrypt_bytes_from_store(&store, &fp1, &encrypted_data, TEST_PASSWORD).unwrap();
    let decrypted2 =
        decrypt_bytes_from_store(&store, &fp2, &encrypted_data, TEST_PASSWORD).unwrap();
    assert_eq!(decrypted1, plaintext);
    assert_eq!(decrypted2, plaintext);
}

#[test]
fn test_keystore_certify_uid() {
    use wecanencrypt::{certify_key, CertificationType};

    let store = KeyStore::open_in_memory().unwrap();

    // Create signer and target keys
    let (signer_key, signer_fp) = create_test_key("Signer <signer@example.com>");
    let (target_key, target_fp) = create_test_key("Target <target@example.com>");
    store.import_key(&signer_key).unwrap();
    store.import_key(&target_key).unwrap();

    // Export target's public key from store, certify it, re-import
    let target_pub = store.export_key(&target_fp).unwrap();
    let signer_sec = store.export_key(&signer_fp).unwrap();

    let certified = certify_key(
        &signer_sec,
        &target_pub,
        CertificationType::Persona,
        Some(&["Target <target@example.com>"]),
        TEST_PASSWORD,
    )
    .unwrap();

    // Re-import certified key and verify certification appears
    store.update_key(&target_fp, &certified).unwrap();

    let updated_key = store.export_key(&target_fp).unwrap();
    let info = parse_key_bytes(&updated_key, true).unwrap();

    let target_uid = info
        .user_ids
        .iter()
        .find(|u| u.value == "Target <target@example.com>")
        .expect("Target UID should exist");

    assert!(
        !target_uid.certifications.is_empty(),
        "Target UID should have certifications after being certified"
    );
}

#[test]
fn v4_upgrade_recalculates_cached_expirations_and_handles_duplicate_uids() {
    use pgp::composed::{Deserializable, SignedSecretKey};
    use pgp::packet::{Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::ser::Serialize;
    use pgp::types::{ExpirationDuration, KeyDetails, Password, SignedUser, Tag, Timestamp};
    use std::num::NonZeroU32;
    use wecanencrypt::{create_key, CipherSuite, SubkeyFlags};

    const START: u32 = 1_700_000_000;
    const LIFETIME: u32 = 3_600;
    let expires = jiff::Timestamp::from_second(i64::from(START + LIFETIME - 100)).unwrap();

    let make_key = |uid: &str| {
        let generated = create_key(
            "",
            &[uid],
            CipherSuite::Cv25519,
            Some(jiff::Timestamp::from_second(i64::from(START - 100)).unwrap()),
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap()
    };

    let cert = |key: &SignedSecretKey,
                created: u32,
                key_expiry: Option<u32>,
                sig_expiry: Option<u32>|
     -> Signature {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &key.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                created,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                key.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        if let Some(seconds) = sig_expiry {
            cfg.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::SignatureExpirationTime(
                    ExpirationDuration::from_secs(NonZeroU32::new(seconds).unwrap()),
                ))
                .unwrap(),
            );
        }
        if let Some(seconds) = key_expiry {
            cfg.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::KeyExpirationTime(
                    ExpirationDuration::from_secs(NonZeroU32::new(seconds).unwrap()),
                ))
                .unwrap(),
            );
        }
        cfg.sign_certification(
            &key.primary_key,
            key.primary_key.public_key(),
            &Password::empty(),
            Tag::UserId,
            &key.details.users[0].id,
        )
        .unwrap()
    };

    // 1. V4 key whose expiry was removed by a newer live certification.
    let mut removed = make_key("Removed <removed@example.org>");
    removed.details.users[0].signatures = vec![
        cert(&removed, START, Some(LIFETIME), None),
        cert(&removed, START + 10, None, None),
    ];

    // 2. V4 key whose newer removal certification has already expired.
    let mut expired_removal = make_key("ExpiredRemoval <expired@example.org>");
    expired_removal.details.users[0].signatures = vec![
        cert(&expired_removal, START, Some(LIFETIME), None),
        cert(&expired_removal, START + 10, None, Some(30)),
    ];

    // 3. V4 key with duplicate UID packets where the second removes expiry.
    let mut duplicate_uid = make_key("Duplicate <dup@example.org>");
    let dup_id = duplicate_uid.details.users[0].id.clone();
    duplicate_uid.details.users = vec![
        SignedUser::new(
            dup_id.clone(),
            vec![cert(&duplicate_uid, START, Some(LIFETIME), None)],
        ),
        SignedUser::new(dup_id, vec![cert(&duplicate_uid, START + 10, None, None)]),
    ];

    let dir = tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = KeyStore::open(&path).unwrap();
    let fp_removed = store
        .import_key(&removed.to_public_key().to_bytes().unwrap())
        .unwrap();
    let fp_expired = store
        .import_key(&expired_removal.to_public_key().to_bytes().unwrap())
        .unwrap();
    let fp_dup = store
        .import_key(&duplicate_uid.to_public_key().to_bytes().unwrap())
        .unwrap();
    drop(store);

    // Simulate a schema v5 (20261221) store written before PR #44:
    // v4_expirations does not exist yet, keys.expiration_time still caches
    // stale static values, and an unreadable 40-char row is also present.
    let corrupt_fp = "0123456789ABCDEF0123456789ABCDEF01234567";
    let corrupt_cached = "2030-01-01T00:00:00Z";
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "DROP TABLE v4_expirations;
             UPDATE schema_version SET version = 20261221;",
        )
        .unwrap();
        let stale = expires.to_string();
        db.execute(
            "UPDATE keys SET expiration_time = ?1 WHERE fingerprint IN (?2, ?3)",
            rusqlite::params![&stale, &fp_removed, &fp_dup],
        )
        .unwrap();
        db.execute(
            "UPDATE keys SET expiration_time = NULL WHERE fingerprint = ?1",
            [&fp_expired],
        )
        .unwrap();
        db.execute(
            "INSERT INTO keys (fingerprint, key_data, is_secret, expiration_time)
             VALUES (?1, ?2, 0, ?3)",
            rusqlite::params![
                corrupt_fp,
                b"not a valid openpgp key".as_slice(),
                corrupt_cached
            ],
        )
        .unwrap();
    }

    // Reopen twice to verify the one-time migration recalculates all V4
    // summaries, clears removed expiries, preserves corrupt legacy rows,
    // and remains idempotent on subsequent opens.
    for _ in 0..2 {
        let store = KeyStore::open(&path).unwrap();
        let summaries: std::collections::HashMap<_, _> = store
            .list_keys_summary()
            .unwrap()
            .into_iter()
            .map(|s| (s.fingerprint.clone(), s.expiration_time))
            .collect();

        for (fp, expected) in [
            (&fp_removed, None),
            (&fp_expired, Some(expires)),
            (&fp_dup, None),
        ] {
            let info = store.get_key_info(fp).unwrap();
            let summary = store.get_key_summary(fp).unwrap();
            assert_eq!(info.expiration_time, expected);
            assert_eq!(summary.expiration_time, info.expiration_time);
            assert_eq!(summaries.get(fp).copied().flatten(), info.expiration_time);
        }

        // Corrupt row was skipped gracefully without losing its legacy cached value.
        assert_eq!(
            store.get_key_summary(corrupt_fp).unwrap().expiration_time,
            Some(corrupt_cached.parse().unwrap())
        );
    }
}
