# Build the project
build:
    cargo build --features card

# Build with post-quantum cryptography
build-pqc:
    cargo build --features pqc

# Exercise all RFC 9980 algorithms and the published test vectors
test-pqc:
    cargo test --locked --release --features pqc --test pqc

# Run all tests
test:
    cargo test --features card --lib --test '*' -- --skip promotion_preserves_existing_public_binding_when_backup_reaches_signature_cap
    cargo test --locked --release --features card --test key_merge_security_tests promotion_preserves_existing_public_binding_when_backup_reaches_signature_cap

# Run a specific test file
test-file file:
    cargo test --features card --test {{file}}

# Run a single test by name
test-one file name:
    cargo test --features card --test {{file}} {{name}}

# Destructive. Use a disposable PC/SC card or an isolated jcecard reader.
test-card:
    cargo test --locked --features card-pcsc --test card_tests -- --ignored --test-threads=1
    cargo test --locked --features card-pcsc --test card_reset_test -- --ignored --test-threads=1

# Run clippy with warnings as errors
lint:
    cargo clippy --features card -- -D warnings

# Check without building
check:
    cargo check --features card
