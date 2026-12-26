//! KeyStore integration tests.
//!
//! These tests require the `keystore` feature to be enabled.

#![cfg(feature = "keystore")]

use std::path::PathBuf;
use tempfile::tempdir;
use wecanencrypt::{
    add_uid, create_key, create_key_simple, create_key_v6_simple, decrypt_bytes_from_store,
    encrypt_bytes_from_store, encrypt_bytes_to_multiple_from_store, get_pub_key, parse_key_bytes,
    revoke_uid, sign_bytes_detached, sign_bytes_detached_from_store, update_password,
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

/// A v7 store may already have the pending table but no queued rows. The v8
/// subkey migration must queue opaque V6 certificates for a later PQC build.
#[cfg(not(feature = "pqc"))]
#[test]
fn v8_upgrade_queues_unsupported_v6_subkeys_even_with_empty_pending_table() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v7-pqc.db");
    let fp = "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F";
    let stale_subkey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    drop(KeyStore::open(&path).unwrap());
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute(
            "INSERT INTO keys (fingerprint, key_data, is_secret) VALUES (?1, ?2, 1)",
            rusqlite::params![fp, include_bytes!("files/rfc9980/a3-secret.asc").as_slice()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO subkeys (fingerprint, subkey_fingerprint, key_id, key_type)
             VALUES (?1, ?2, 'AAAAAAAAAAAAAAAA', 'signing')",
            rusqlite::params![fp, stale_subkey],
        )
        .unwrap();
        db.execute("UPDATE schema_version SET version = 20261223", [])
            .unwrap();
        db.execute("DELETE FROM pending_v6_expirations", [])
            .unwrap();
    }

    for _ in 0..2 {
        drop(KeyStore::open(&path).unwrap());
        let db = rusqlite::Connection::open(&path).unwrap();
        let pending: String = db
            .query_row(
                "SELECT fingerprint FROM pending_v6_expirations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pending, fp);
        let retained: String = db
            .query_row(
                "SELECT subkey_fingerprint FROM subkeys WHERE fingerprint = ?1",
                [fp],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, stale_subkey);
    }
}

/// A V6 certificate with a classical primary (e.g. Ed25519) and an unsupported
/// PQC signing subkey must still be queued in `pending_v6_expirations` in a
/// non-PQC build on both `import_key` and `migrate_v8` so a later PQC-enabled
/// open can verify the subkey's back-signature and index it.
#[cfg(not(feature = "pqc"))]
#[test]
fn hybrid_v6_with_unsupported_pqc_signing_subkey_queued_for_reindexing() {
    use pgp::composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
    use pgp::packet::{
        KeyFlags, PublicSubkey, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    };
    use pgp::ser::Serialize;
    use pgp::types::{KeyDetails, Password, Timestamp};
    use rand::rng;

    let alice = wecanencrypt::create_key_v6(
        TEST_PASSWORD,
        &["Hybrid V6 <hybrid@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        None,
        None,
        wecanencrypt::SubkeyFlags::encryption_only(),
        false,
        false,
    )
    .unwrap();
    let alice_sec = SignedSecretKey::from_armor_single(alice.secret_key.as_slice())
        .map(|(k, _)| k)
        .or_else(|_| SignedSecretKey::from_bytes(alice.secret_key.as_slice()))
        .unwrap();
    let (pqc_sec, _) = SignedSecretKey::from_armor_single(
        include_bytes!("files/rfc9980/a3-secret.asc").as_slice(),
    )
    .unwrap();
    // Reuse the opaque PQC key material (PublicParams::Unknown without `pqc`) as a V6 subkey.
    let pqc_pub = pqc_sec.primary_key.public_key();
    let pqc_sub_pub = PublicSubkey::new(
        pqc_pub.version(),
        pqc_pub.algorithm(),
        pqc_pub.created_at(),
        pqc_pub.legacy_v3_expiration_days(),
        pqc_pub.public_params().clone(),
    )
    .unwrap();

    let mut sign_flags = KeyFlags::default();
    sign_flags.set_sign(true);
    let mut cfg = SignatureConfig::from_key(
        &mut rng(),
        &alice_sec.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            alice_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(sign_flags)).unwrap(),
    ];
    let binding = cfg
        .sign_subkey_binding(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(TEST_PASSWORD),
            &pqc_sub_pub,
        )
        .unwrap();

    let mut hybrid_pub: SignedPublicKey = alice_sec.to_public_key();
    hybrid_pub
        .public_subkeys
        .push(SignedPublicSubKey::new(pqc_sub_pub, vec![binding]));
    let hybrid_bytes = hybrid_pub.to_bytes().unwrap();

    let dir = tempdir().unwrap();
    let path = dir.path().join("hybrid-v6.db");
    let store = KeyStore::open(&path).unwrap();
    let fp = store.import_key(&hybrid_bytes).unwrap();
    drop(store);

    // 1. import_key queued the hybrid V6 key in pending_v6_expirations.
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        let queued: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM pending_v6_expirations WHERE fingerprint = ?1",
                [&fp],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            queued, 1,
            "import_key must queue hybrid V6 key with unsupported PQC signing subkey"
        );
        // Simulate a v7 store with an empty pending queue before v8 migration.
        db.execute("UPDATE schema_version SET version = 20261223", [])
            .unwrap();
        db.execute("DELETE FROM pending_v6_expirations", [])
            .unwrap();
    }

    // 2. Re-opening triggers migrate_v8, which must re-queue the hybrid V6 key.
    drop(KeyStore::open(&path).unwrap());
    let db = rusqlite::Connection::open(&path).unwrap();
    let queued: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM pending_v6_expirations WHERE fingerprint = ?1",
            [&fp],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        queued, 1,
        "migrate_v8 must queue hybrid V6 key with unsupported PQC signing subkey"
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn hybrid_v6_with_unsupported_pqc_encryption_subkey_queued_for_reindexing() {
    use pgp::composed::{Deserializable, SignedPublicSubKey, SignedSecretKey};
    use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::ser::Serialize;
    use pgp::types::{KeyDetails, Password, PublicParams, Timestamp};

    let alice = wecanencrypt::create_key_v6(
        "",
        &["Hybrid Encryption <hybrid-enc@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        false,
    )
    .unwrap();
    let alice_secret = SignedSecretKey::from_bytes(alice.secret_key.as_slice()).unwrap();
    let (pqc_secret, _) = SignedSecretKey::from_armor_single(
        include_bytes!("files/rfc9980/a3-secret.asc").as_slice(),
    )
    .unwrap();
    let pqc_enc = pqc_secret.secret_subkeys[0].key.public_key().clone();
    assert!(matches!(
        pqc_enc.public_params(),
        PublicParams::Unknown { .. }
    ));

    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &alice_secret.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            alice_secret.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let binding = cfg
        .sign_subkey_binding(
            &alice_secret.primary_key,
            alice_secret.primary_key.public_key(),
            &Password::empty(),
            &pqc_enc,
        )
        .unwrap();
    let pqc_fp = hex::encode_upper(pqc_enc.fingerprint().as_bytes());
    let mut hybrid = alice_secret.to_public_key();
    hybrid
        .public_subkeys
        .push(SignedPublicSubKey::new(pqc_enc, vec![binding]));
    let bytes = hybrid.to_bytes().unwrap();

    let dir = tempdir().unwrap();
    let path = dir.path().join("hybrid-pqc-encryption.db");
    let store = KeyStore::open(&path).unwrap();
    let fp = store.import_key(&bytes).unwrap();
    let summary = store.get_key_summary(&fp).unwrap();
    assert!(summary.subkeys.iter().any(|sk| sk.fingerprint == pqc_fp
        && sk
            .algorithm
            .as_deref()
            .is_some_and(|algorithm| algorithm.starts_with("Unknown"))));
    drop(store);

    let db = rusqlite::Connection::open(&path).unwrap();
    let queued: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM pending_v6_expirations WHERE fingerprint = ?1",
            [&fp],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(queued, 1, "opaque encryption subkey must queue reindexing");
    db.execute("UPDATE schema_version SET version = 20261223", [])
        .unwrap();
    db.execute("DELETE FROM pending_v6_expirations", [])
        .unwrap();
    drop(db);

    drop(KeyStore::open(&path).unwrap());
    let db = rusqlite::Connection::open(&path).unwrap();
    let queued: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM pending_v6_expirations WHERE fingerprint = ?1",
            [&fp],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(queued, 1, "v8 migration must requeue opaque encryption");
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

#[test]
fn f06_keystore_blocks_subkey_hijacking_and_unverified_subkey_indexing() {
    use pgp::composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
    use pgp::packet::{
        KeyFlags, PublicSubkey, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    };
    use pgp::ser::Serialize;
    use pgp::types::{KeyDetails, Password, Timestamp};
    use rand::rng;
    use wecanencrypt::{decrypt_and_verify, sign_and_encrypt_to_multiple, DecryptVerifySignature};

    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 120)).unwrap();
    let alice = create_key(
        TEST_PASSWORD,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let bob = create_key(
        TEST_PASSWORD,
        &["Bob <bob@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let mallory_sign_spoof_base = create_key(
        TEST_PASSWORD,
        &["Mallory SpoofSign <m1@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let mallory_enc_spoof_base = create_key(
        TEST_PASSWORD,
        &["Mallory SpoofEnc <m2@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let victim_unverified = create_key(
        TEST_PASSWORD,
        &["Unverified <u@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();

    let alice_sec = SignedSecretKey::from_bytes(alice.secret_key.as_slice()).unwrap();
    let m1_sec =
        SignedSecretKey::from_bytes(mallory_sign_spoof_base.secret_key.as_slice()).unwrap();
    let m2_sec = SignedSecretKey::from_bytes(mallory_enc_spoof_base.secret_key.as_slice()).unwrap();
    let unv_sec = SignedSecretKey::from_bytes(victim_unverified.secret_key.as_slice()).unwrap();

    let alice_sign_pub = alice_sec
        .secret_subkeys
        .iter()
        .find(|sk| {
            sk.signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyBinding) && s.key_flags().sign())
        })
        .unwrap()
        .key
        .public_key()
        .clone();
    let alice_enc_pub = alice_sec
        .secret_subkeys
        .iter()
        .find(|sk| {
            sk.signatures.iter().any(|s| {
                s.typ() == Some(SignatureType::SubkeyBinding)
                    && (s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())
            })
        })
        .unwrap()
        .key
        .public_key()
        .clone();
    let unv_sub_pub = unv_sec.secret_subkeys[0].key.public_key().clone();

    let alice_fp = alice.fingerprint.clone();
    let alice_primary_kid = hex::encode_upper(alice_sec.primary_key.legacy_key_id());
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());
    let alice_sign_kid = hex::encode_upper(alice_sign_pub.legacy_key_id());
    let alice_enc_fp = hex::encode_upper(alice_enc_pub.fingerprint().as_bytes());
    let unv_sub_fp = hex::encode_upper(unv_sub_pub.fingerprint().as_bytes());

    let bind = |mallory: &SignedSecretKey, subkey: &PublicSubkey, flags: KeyFlags| -> Signature {
        let mut cfg = SignatureConfig::from_key(
            &mut rng(),
            &mallory.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                mallory.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        cfg.sign_subkey_binding(
            &mallory.primary_key,
            mallory.primary_key.public_key(),
            &Password::from(TEST_PASSWORD),
            subkey,
        )
        .unwrap()
    };

    // A genuine signing binding may also grant encryption. Its signing
    // precedence must survive the dual-use flag combination.
    let mut alice_dual: SignedPublicKey = alice_sec.to_public_key();
    let signing = alice_dual
        .public_subkeys
        .iter_mut()
        .find(|sk| sk.key == alice_sign_pub)
        .unwrap();
    let backsig = signing
        .signatures
        .iter()
        .flat_map(|sig| sig.config().into_iter())
        .flat_map(|cfg| cfg.hashed_subpackets().chain(cfg.unhashed_subpackets()))
        .find_map(|sp| match &sp.data {
            SubpacketData::EmbeddedSignature(sig) => Some(sig.clone()),
            _ => None,
        })
        .unwrap();
    let mut dual_flags = KeyFlags::default();
    dual_flags.set_sign(true);
    dual_flags.set_encrypt_comms(true);
    let mut dual_cfg = SignatureConfig::from_key(
        &mut rng(),
        &alice_sec.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    dual_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            now_secs,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            alice_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(dual_flags)).unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(backsig)).unwrap(),
    ];
    signing.signatures = vec![dual_cfg
        .sign_subkey_binding(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(TEST_PASSWORD),
            &alice_sign_pub,
        )
        .unwrap()];
    let alice_dual_bytes = alice_dual.to_bytes().unwrap();
    let dual_info = parse_key_bytes(&alice_dual_bytes, true).unwrap();
    assert_eq!(
        dual_info
            .subkeys
            .iter()
            .find(|subkey| subkey.fingerprint == alice_sign_fp)
            .unwrap()
            .key_type,
        wecanencrypt::KeyType::Signing,
    );

    // Mallory 1: attaches Alice's signing subkey with KeyFlags::sign (no back-sig),
    // PLUS an unverified subkey with zero valid binding signatures.
    let mut sign_flags = KeyFlags::default();
    sign_flags.set_sign(true);
    let mut m1_pub: SignedPublicKey = m1_sec.to_public_key();
    m1_pub.public_subkeys.push(SignedPublicSubKey::new(
        alice_sign_pub.clone(),
        vec![bind(&m1_sec, &alice_sign_pub, sign_flags)],
    ));
    m1_pub
        .public_subkeys
        .push(SignedPublicSubKey::new(unv_sub_pub.clone(), vec![]));
    let m1_bytes = m1_pub.to_bytes().unwrap();

    // Mallory 2: attaches Alice's signing subkey, Alice's encryption subkey, AND Alice's
    // primary key as encryption subkeys (valid primary binding, no back-sig required).
    let mut enc_flags = KeyFlags::default();
    enc_flags.set_encrypt_comms(true);
    let alice_primary_as_sub = PublicSubkey::new(
        alice_sec.primary_key.version(),
        alice_sec.primary_key.algorithm(),
        alice_sec.primary_key.created_at(),
        None,
        alice_sec.primary_key.public_params().clone(),
    )
    .unwrap();
    let mut m2_pub: SignedPublicKey = m2_sec.to_public_key();
    m2_pub.public_subkeys.push(SignedPublicSubKey::new(
        alice_sign_pub.clone(),
        vec![bind(&m2_sec, &alice_sign_pub, enc_flags.clone())],
    ));
    m2_pub.public_subkeys.push(SignedPublicSubKey::new(
        alice_enc_pub.clone(),
        vec![bind(&m2_sec, &alice_enc_pub, enc_flags.clone())],
    ));
    m2_pub.public_subkeys.push(SignedPublicSubKey::new(
        alice_primary_as_sub.clone(),
        vec![bind(&m2_sec, &alice_primary_as_sub, enc_flags)],
    ));
    let m2_bytes = m2_pub.to_bytes().unwrap();

    // Test BOTH import orders: Alice first, and Mallory first.
    for alice_first in [true, false] {
        let store = KeyStore::open_in_memory().unwrap();
        let (fp_m1, fp_m2);
        if alice_first {
            store.import_key(&alice_dual_bytes).unwrap();
            fp_m1 = store.import_key(&m1_bytes).unwrap();
            fp_m2 = store.import_key(&m2_bytes).unwrap();
        } else {
            fp_m1 = store.import_key(&m1_bytes).unwrap();
            fp_m2 = store.import_key(&m2_bytes).unwrap();
            store.import_key(&alice_dual_bytes).unwrap();
        }

        // 1. Mallory 1's unverified subkey & missing-backsig signing subkey MUST NOT be indexed.
        let m1_summary = store.get_key_summary(&fp_m1).unwrap();
        assert!(
            !m1_summary
                .subkeys
                .iter()
                .any(|s| s.fingerprint == alice_sign_fp || s.fingerprint == unv_sub_fp),
            "unverified or missing-backsig subkeys must not be indexed in subkeys table"
        );
        assert!(store
            .find_by_subkey_fingerprint(&unv_sub_fp)
            .unwrap()
            .is_none());

        // 2. Alice's summary MUST retain primary + signing subkey + encryption subkey (never wiped!).
        let alice_summary = store.get_key_summary(&alice_fp).unwrap();
        let alice_indexed_fps: std::collections::HashSet<_> = alice_summary
            .subkeys
            .iter()
            .map(|s| s.fingerprint.as_str())
            .collect();
        assert!(alice_indexed_fps.contains(alice_fp.as_str()));
        assert!(alice_indexed_fps.contains(alice_sign_fp.as_str()));
        assert!(alice_indexed_fps.contains(alice_enc_fp.as_str()));

        // 3. Lookups for Alice's signing subkey MUST always return Alice first
        //    (back-signature-verified 'signing' beats 'encryption', regardless of import order).
        let by_sign_fp = store
            .find_by_subkey_fingerprint(&alice_sign_fp)
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_key_bytes(&by_sign_fp, true).unwrap().fingerprint,
            alice_fp
        );

        let by_sign_kid = store.find_by_key_id(&alice_sign_kid).unwrap().unwrap();
        assert_eq!(
            parse_key_bytes(&by_sign_kid, true).unwrap().fingerprint,
            alice_fp
        );

        let all_sign = store
            .find_all_by_subkey_fingerprint(&alice_sign_fp)
            .unwrap();
        let all_sign_fps: Vec<String> = all_sign
            .iter()
            .map(|b| parse_key_bytes(b, true).unwrap().fingerprint)
            .collect();
        assert_eq!(
            all_sign_fps,
            vec![alice_fp.clone(), fp_m2.clone()],
            "Alice must be first, M2 second, and M1 excluded (alice_first={alice_first})"
        );
        let all_by_kid = store.find_all_by_key_id(&alice_sign_kid).unwrap();
        assert_eq!(
            all_by_kid
                .iter()
                .map(|bytes| parse_key_bytes(bytes, true).unwrap().fingerprint)
                .collect::<Vec<_>>(),
            vec![alice_fp.clone(), fp_m2.clone()],
        );

        // 4. Lookups for Alice's primary key MUST always return Alice first
        //    (primary row beats M2's subkey claim regardless of import order).
        let by_primary_fp = store
            .find_by_subkey_fingerprint(&alice_fp)
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_key_bytes(&by_primary_fp, true).unwrap().fingerprint,
            alice_fp
        );
        let by_primary_kid = store.find_by_key_id(&alice_primary_kid).unwrap().unwrap();
        assert_eq!(
            parse_key_bytes(&by_primary_kid, true).unwrap().fingerprint,
            alice_fp
        );

        // 5. Lookups for Alice's encryption subkey return both candidates; when Alice was
        //    imported first, Alice stays first even after refreshing/re-importing Alice.
        let all_enc = store.find_all_by_subkey_fingerprint(&alice_enc_fp).unwrap();
        assert_eq!(all_enc.len(), 2);
        if alice_first {
            store.import_key(&alice_dual_bytes).unwrap();
            let by_enc_fp = store
                .find_by_subkey_fingerprint(&alice_enc_fp)
                .unwrap()
                .unwrap();
            assert_eq!(
                parse_key_bytes(&by_enc_fp, true).unwrap().fingerprint,
                alice_fp,
                "re-importing Alice must not lose rowid precedence to later-imported M2"
            );
        }

        // 6. End-to-end F-01 + F-06 check: decrypt_and_verify resolving signers via KeyStore
        //    must attribute Alice's real signed message to Alice, never Mallory.
        let ct = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            TEST_PASSWORD,
            &[bob.public_key.as_bytes()],
            b"end-to-end keystore verify",
            false,
        )
        .unwrap();
        let dv = decrypt_and_verify(&bob.secret_key, &ct, TEST_PASSWORD, |issuer_ids| {
            for id in issuer_ids {
                if id.len() >= 40 {
                    if let Ok(Some(k)) = store.find_by_subkey_fingerprint(id) {
                        return Some(k);
                    }
                } else if let Ok(Some(k)) = store.find_by_key_id(id) {
                    return Some(k);
                }
            }
            None
        })
        .unwrap();
        assert_eq!(
            dv.signature,
            DecryptVerifySignature::Good {
                verifier_fingerprint: alice_sign_fp.clone(),
            }
        );
    }
}

#[test]
fn f06_schema_v7_to_v8_migration_repairs_hijacked_subkeys_and_preserves_card_links() {
    use pgp::composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
    use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::ser::Serialize;
    use pgp::types::{KeyDetails, Password, Timestamp};
    use rand::rng;
    use wecanencrypt::create_key_v6;

    let alice_v4 = create_key(
        TEST_PASSWORD,
        &["Alice V4 <alice@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let bob_v6 = create_key_v6(
        "",
        &["Bob V6 <bob@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        false,
    )
    .unwrap();
    let mallory_base = create_key(
        TEST_PASSWORD,
        &["Mallory <mallory@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();

    let alice_sec = SignedSecretKey::from_bytes(alice_v4.secret_key.as_slice()).unwrap();
    let mallory_sec = SignedSecretKey::from_bytes(mallory_base.secret_key.as_slice()).unwrap();
    let alice_sign_pub = alice_sec
        .secret_subkeys
        .iter()
        .find(|sk| {
            sk.signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyBinding) && s.key_flags().sign())
        })
        .unwrap()
        .key
        .public_key()
        .clone();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());
    let alice_sign_kid = hex::encode_upper(alice_sign_pub.legacy_key_id());

    // Mallory attaches Alice's signing subkey with KeyFlags::sign and NO back-signature.
    let mut sign_flags = KeyFlags::default();
    sign_flags.set_sign(true);
    let mut cfg = SignatureConfig::from_key(
        &mut rng(),
        &mallory_sec.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            mallory_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(sign_flags)).unwrap(),
    ];
    let bad_binding = cfg
        .sign_subkey_binding(
            &mallory_sec.primary_key,
            mallory_sec.primary_key.public_key(),
            &Password::from(TEST_PASSWORD),
            &alice_sign_pub,
        )
        .unwrap();
    let mut mallory_pub: SignedPublicKey = mallory_sec.to_public_key();
    mallory_pub.public_subkeys.push(SignedPublicSubKey::new(
        alice_sign_pub.clone(),
        vec![bad_binding],
    ));
    let mallory_bytes = mallory_pub.to_bytes().unwrap();

    let dir = tempdir().unwrap();
    let path = dir.path().join("migrate_v8.db");
    let store = KeyStore::open(&path).unwrap();
    let fp_alice = store.import_key(alice_v4.public_key.as_bytes()).unwrap();
    let fp_bob = store.import_key(bob_v6.public_key.as_bytes()).unwrap();
    let fp_mallory = store.import_key(&mallory_bytes).unwrap();
    store
        .save_card_key(
            &fp_alice,
            "0006:12345678",
            "12345678",
            Some("Yubico"),
            "signature",
            &alice_sign_fp,
        )
        .unwrap();
    drop(store);

    // Simulate a pre-v8 (20261223) database where `subkeys` still had global
    // `subkey_fingerprint UNIQUE`, Mallory had hijacked Alice's signing subkey row
    // (wiping Alice's row), and a corrupt legacy key row also exists.
    let corrupt_fp = "AABBCCDDEEFF00112233445566778899AABBCCDD";
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute("PRAGMA foreign_keys = ON", []).unwrap();
        db.execute_batch(
            "DROP TABLE subkeys;
             CREATE TABLE subkeys (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 fingerprint TEXT NOT NULL,
                 subkey_fingerprint TEXT NOT NULL UNIQUE,
                 key_id TEXT NOT NULL,
                 key_type TEXT NOT NULL,
                 algorithm TEXT,
                 bit_length INTEGER,
                 FOREIGN KEY (fingerprint) REFERENCES keys(fingerprint) ON DELETE CASCADE
             );
             CREATE INDEX idx_subkeys_key_id ON subkeys(key_id);
             UPDATE schema_version SET version = 20261223;",
        )
        .unwrap();
        // Seed hijacked state: Mallory owns alice_sign_fp; Alice has NO subkey rows at all.
        db.execute(
            "INSERT INTO subkeys (fingerprint, subkey_fingerprint, key_id, key_type, algorithm, bit_length)
             VALUES (?1, ?2, ?3, 'signing', 'EdDSA', 255)",
            rusqlite::params![&fp_mallory, &alice_sign_fp, &alice_sign_kid],
        )
        .unwrap();
        // Seed corrupt legacy row + its existing subkeys row to ensure graceful preservation.
        db.execute(
            "INSERT INTO keys (fingerprint, key_data, is_secret) VALUES (?1, ?2, 0)",
            rusqlite::params![corrupt_fp, b"corrupt-blob".as_slice()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO subkeys (fingerprint, subkey_fingerprint, key_id, key_type)
             VALUES (?1, ?1, '8899AABBCCDD0011', 'certification')",
            [corrupt_fp],
        )
        .unwrap();
    }

    // Reopen twice to verify both upgrade repair and idempotency.
    for _ in 0..2 {
        let store = KeyStore::open(&path).unwrap();

        // Alice's signing subkey row was restored and Mallory's spoofed row purged.
        let found = store
            .find_by_subkey_fingerprint(&alice_sign_fp)
            .unwrap()
            .unwrap();
        assert_eq!(parse_key_bytes(&found, true).unwrap().fingerprint, fp_alice);
        assert_eq!(
            store
                .find_all_by_subkey_fingerprint(&alice_sign_fp)
                .unwrap()
                .len(),
            1
        );

        let mallory_summary = store.get_key_summary(&fp_mallory).unwrap();
        assert!(
            !mallory_summary
                .subkeys
                .iter()
                .any(|s| s.fingerprint == alice_sign_fp),
            "v8 backfill must purge Mallory's missing-backsig signing subkey"
        );

        // V4 Alice and V6 Bob summaries match live get_key_info subkey sets.
        for fp in [&fp_alice, &fp_bob] {
            let summary = store.get_key_summary(fp).unwrap();
            let info = store.get_key_info(fp).unwrap();
            let summary_fps: std::collections::HashSet<_> = summary
                .subkeys
                .iter()
                .map(|s| s.fingerprint.as_str())
                .collect();
            assert!(summary_fps.contains(fp.as_str()));
            for sk in &info.subkeys {
                assert!(
                    summary_fps.contains(sk.fingerprint.as_str()),
                    "summary missing verified subkey {} for {fp}",
                    sk.fingerprint
                );
            }
        }

        // Card association survived v8 migration untouched.
        let cards = store.get_card_keys(&fp_alice).unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].card_ident, "0006:12345678");

        // Corrupt legacy row preserved gracefully.
        let corrupt_summary = store.get_key_summary(corrupt_fp).unwrap();
        assert_eq!(corrupt_summary.subkeys.len(), 1);
    }
}

#[test]
fn v8_upgrade_refreshes_revocation_and_expiry_caches() {
    use pgp::composed::{Deserializable, SignedSecretKey};
    use pgp::packet::{Subpacket, SubpacketData};
    use pgp::ser::Serialize;
    use pgp::types::KeyDetails;

    let alice = create_key(
        "",
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let bob = create_key(
        "",
        &["Bob <bob@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let mut revoked = SignedSecretKey::from_bytes(
        wecanencrypt::revoke_key(&alice.secret_key, "")
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let bob_secret = SignedSecretKey::from_bytes(bob.secret_key.as_slice()).unwrap();
    let revocation = &mut revoked.details.revocation_signatures[0];
    revocation.unhashed_subpacket_remove(0).unwrap();
    revocation
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                bob_secret.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();
    let revoked_bytes = revoked.to_public_key().to_bytes().unwrap();

    let expires = jiff::civil::date(2030, 1, 1)
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .unwrap()
        .timestamp();
    let v6 = wecanencrypt::create_key_v6(
        "",
        &["V6 <v6@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        Some(expires),
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();

    let dir = tempdir().unwrap();
    let path = dir.path().join("v8-policy-cache.db");
    let store = KeyStore::open(&path).unwrap();
    let v4_fp = store.import_key(&revoked_bytes).unwrap();
    let v6_fp = store.import_key(v6.public_key.as_bytes()).unwrap();
    let v4_live = store.get_key_info(&v4_fp).unwrap();
    let v6_live = store.get_key_info(&v6_fp).unwrap();
    assert!(v4_live.is_revoked);
    assert!(v6_live.expiration_time.is_some());
    drop(store);

    // Model a v7 store whose summary columns and expiry windows were cached
    // under older signature policy, with an empty pending V6 queue.
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE keys SET is_revoked = 0, revocation_time = NULL,
                expiration_time = '1999-01-01T00:00:00Z' WHERE fingerprint = ?1",
        [&v4_fp],
    )
    .unwrap();
    db.execute(
        "UPDATE keys SET expiration_time = '1999-01-01T00:00:00Z'
                WHERE fingerprint = ?1",
        [&v6_fp],
    )
    .unwrap();
    db.execute(
        "DELETE FROM v4_expirations WHERE fingerprint = ?1",
        [&v4_fp],
    )
    .unwrap();
    db.execute(
        "DELETE FROM v6_expirations WHERE fingerprint = ?1",
        [&v6_fp],
    )
    .unwrap();
    db.execute("DELETE FROM pending_v6_expirations", [])
        .unwrap();
    db.execute("UPDATE schema_version SET version = 20261223", [])
        .unwrap();
    drop(db);

    for _ in 0..2 {
        let store = KeyStore::open(&path).unwrap();
        let v4_summary = store.get_key_summary(&v4_fp).unwrap();
        let v6_summary = store.get_key_summary(&v6_fp).unwrap();
        assert_eq!(v4_summary.is_revoked, v4_live.is_revoked);
        assert_eq!(v4_summary.expiration_time, v4_live.expiration_time);
        assert_eq!(v6_summary.expiration_time, v6_live.expiration_time);
    }
}

#[test]
fn v9_upgrade_rebuilds_revoked_uid_expiry_windows() {
    let now = jiff::Timestamp::now().as_second();
    let created = jiff::Timestamp::from_second(now - 3_600).unwrap();
    let expires = jiff::Timestamp::from_second(now + 86_400).unwrap();
    let key = create_key(
        "",
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        Some(expires),
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let revoked = revoke_uid(&key.secret_key, "Alice <alice@example.org>", "").unwrap();

    let dir = tempdir().unwrap();
    let path = dir.path().join("v9-uid-expiry.db");
    let store = KeyStore::open(&path).unwrap();
    let fingerprint = store.import_key(&revoked).unwrap();
    assert!(store
        .get_key_info(&fingerprint)
        .unwrap()
        .expiration_time
        .is_none());
    drop(store);

    // Model a v8 store whose cached window and legacy summary still grant
    // the revoked UID's future key expiry.
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO v4_expirations
         (fingerprint, priority, valid_from, valid_until, expiration_time)
         VALUES (?1, 0, ?2, ?3, ?4)",
        rusqlite::params![fingerprint, now - 3_600, now + 86_400, expires.to_string()],
    )
    .unwrap();
    db.execute(
        "UPDATE keys SET expiration_time = ?1 WHERE fingerprint = ?2",
        rusqlite::params![expires.to_string(), fingerprint],
    )
    .unwrap();
    db.execute("UPDATE schema_version SET version = 20261224", [])
        .unwrap();
    drop(db);

    for _ in 0..2 {
        let store = KeyStore::open(&path).unwrap();
        let live = store.get_key_info(&fingerprint).unwrap();
        let summary = store.get_key_summary(&fingerprint).unwrap();
        assert_eq!(summary.expiration_time, live.expiration_time);
        assert!(summary.expiration_time.is_none());
    }
}

#[test]
fn v9_upgrade_reindexes_v4_and_v6_subkeys() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v9-subkeys.db");
    let v4 = create_key_simple(TEST_PASSWORD, &["V4 <v4@example.org>"]).unwrap();
    let v6 = create_key_v6_simple(
        TEST_PASSWORD,
        &["V6 <v6@example.org>"],
        CipherSuite::Cv25519Modern,
    )
    .unwrap();
    let store = KeyStore::open(&path).unwrap();
    let fingerprints = [
        store.import_key(&v4.secret_key).unwrap(),
        store.import_key(&v6.secret_key).unwrap(),
    ];
    let expected: Vec<_> = fingerprints
        .iter()
        .map(|fp| {
            store
                .get_key_summary(fp)
                .unwrap()
                .subkeys
                .into_iter()
                .map(|subkey| (subkey.fingerprint, subkey.key_type))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(expected.iter().all(|subkeys| subkeys.len() > 1));
    drop(store);

    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("UPDATE subkeys SET key_type = 'stale'", [])
        .unwrap();
    db.execute("UPDATE schema_version SET version = 20261224", [])
        .unwrap();
    drop(db);

    let store = KeyStore::open(&path).unwrap();
    for (fingerprint, expected_subkeys) in fingerprints.iter().zip(expected) {
        let actual: Vec<_> = store
            .get_key_summary(fingerprint)
            .unwrap()
            .subkeys
            .into_iter()
            .map(|subkey| (subkey.fingerprint, subkey.key_type))
            .collect();
        assert_eq!(actual, expected_subkeys);
    }
}

#[test]
fn summary_primary_uid_skips_revoked_first_uid_on_import_and_upgrade() {
    let first = "Old <old@example.org>";
    let second = "Current <current@example.org>";
    let keys = [
        create_key_simple("", &[first, second]).unwrap(),
        create_key_v6_simple("", &[first, second], CipherSuite::Cv25519Modern).unwrap(),
    ];
    let dir = tempdir().unwrap();
    let path = dir.path().join("v9-primary-uid.db");
    let store = KeyStore::open(&path).unwrap();
    let mut fingerprints = Vec::new();
    for key in keys {
        let revoked = revoke_uid(&key.secret_key, first, "").unwrap();
        let fingerprint = store.import_key(&revoked).unwrap();
        assert_eq!(
            store
                .get_key_summary(&fingerprint)
                .unwrap()
                .primary_uid
                .as_deref(),
            Some(second)
        );
        assert!(store.get_key_info(&fingerprint).unwrap().user_ids[0].revoked);
        fingerprints.push(fingerprint);
    }
    drop(store);

    for old_version in [20261225, 20261224] {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute("UPDATE keys SET primary_uid = ?1", [first])
            .unwrap();
        db.execute("UPDATE schema_version SET version = ?1", [old_version])
            .unwrap();
        drop(db);

        let store = KeyStore::open(&path).unwrap();
        for fingerprint in &fingerprints {
            assert_eq!(
                store
                    .get_key_summary(fingerprint)
                    .unwrap()
                    .primary_uid
                    .as_deref(),
                Some(second)
            );
        }
        assert!(store
            .list_keys_summary()
            .unwrap()
            .iter()
            .all(|summary| summary.primary_uid.as_deref() == Some(second)));
        drop(store);
    }
}

#[test]
fn f06_duplicate_subkey_packets_and_self_subkey_handled_cleanly() {
    use pgp::composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
    use pgp::packet::PublicSubkey;
    use pgp::ser::Serialize;
    use pgp::types::KeyDetails;

    let alice = create_key(
        TEST_PASSWORD,
        &["Alice Dup <dup-sub@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let alice_sec = SignedSecretKey::from_bytes(alice.secret_key.as_slice()).unwrap();
    let mut alice_pub: SignedPublicKey = alice_sec.to_public_key();
    let first_sub_key = alice_pub.public_subkeys[0].key.clone();
    let first_sub_fp = hex::encode_upper(first_sub_key.fingerprint().as_bytes());

    // Prepend an empty duplicate packet for the same subkey BEFORE the valid one,
    // plus a malformed self-subkey packet with the primary key's own parameters.
    let self_sub = PublicSubkey::new(
        alice_pub.primary_key.version(),
        alice_pub.primary_key.algorithm(),
        alice_pub.primary_key.created_at(),
        None,
        alice_pub.primary_key.public_params().clone(),
    )
    .unwrap();
    alice_pub
        .public_subkeys
        .insert(0, SignedPublicSubKey::new(first_sub_key, vec![]));
    alice_pub
        .public_subkeys
        .push(SignedPublicSubKey::new(self_sub, vec![]));

    let store = KeyStore::open_in_memory().unwrap();
    let fp = store.import_key(&alice_pub.to_bytes().unwrap()).unwrap();
    assert_eq!(fp, alice.fingerprint);

    // Primary row must remain 'certification' and the split subkey must still be indexed once.
    let summary = store.get_key_summary(&fp).unwrap();
    let primary_rows: Vec<_> = summary
        .subkeys
        .iter()
        .filter(|s| s.fingerprint == fp)
        .collect();
    assert_eq!(primary_rows.len(), 1);
    assert_eq!(primary_rows[0].key_type, "certification");

    let sub_rows: Vec<_> = summary
        .subkeys
        .iter()
        .filter(|s| s.fingerprint == first_sub_fp)
        .collect();
    assert_eq!(sub_rows.len(), 1);
}
