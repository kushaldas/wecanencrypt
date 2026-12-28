//! Destructive smart card reset test.
//!
//! This test is in a separate file because it ERASES ALL DATA on the card.
//! Run separately with: cargo test --locked --features card-pcsc --test card_reset_test -- --ignored
//!
//! WARNING: This will:
//! - Block the PINs as part of the factory reset
//! - Factory reset the card
//! - Erase ALL keys and settings
//! - Reset PINs to defaults (User: 123456, Admin: 12345678)

#[cfg(feature = "card-pcsc")]
mod card_reset_test {
    use wecanencrypt::card::{reset_card, verify_admin_pin, verify_user_pin};

    #[test]
    #[ignore = "DESTRUCTIVE: requires physical smart card, will reset to factory defaults"]
    fn test_reset_card() {
        // Use the same explicit reader selection as the rest of the suite.
        // The card library handles PIN blocking as part of factory_reset.
        let ident = std::env::var("WECAN_CARD_IDENT").ok();
        let ident = ident.as_deref();
        reset_card(ident).expect("factory reset failed");

        // A successful reset must restore both default PINs.
        assert!(verify_user_pin(b"123456", ident).expect("verify default user PIN"));
        assert!(verify_admin_pin(b"12345678", ident).expect("verify default admin PIN"));
    }
}
