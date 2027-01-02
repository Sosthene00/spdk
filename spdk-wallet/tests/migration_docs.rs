//! Guards the migration story for the removed signing surface
//! (CM-NR0 finding 1, applied by CM-NC0).
//!
//! The CM-N0 cleanup (37747a78) deleted `SpClient::sign_transaction` — the
//! only transaction-signing implementation on this branch — together with its
//! taproot sighash helper, `SilentPaymentKeyMaterial::try_from_byte_array_v0`
//! and `SpClient::client_fingerprint`. `MIGRATION.md` must record that removal
//! and the replacement plan, otherwise a consumer migrating to this branch is
//! silently blocked from producing a signed transaction.

use std::path::Path;

const MIGRATION_MD: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../MIGRATION.md");

#[test]
fn migration_md_documents_the_signing_surface_removal() {
    let doc = std::fs::read_to_string(Path::new(MIGRATION_MD))
        .expect("MIGRATION.md exists at the repo root");
    for needle in [
        "sign_transaction",
        "cannot produce a signed transaction",
        "partial_secret_for_selected_utxos",
        // CM-NR8 F1 (applied by CM-NC8): Dana pins a FROZEN REV of the
        // separate cygnet3/spdk master lineage (cygnet3/dana
        // rust/Cargo.toml), not a tracking `@master` reference — the doc
        // must not read as tracking master.
        "pins a frozen rev",
    ] {
        assert!(
            doc.contains(needle),
            "MIGRATION.md must mention {needle:?}: the signing surface was removed and \
             migrating consumers need the removal plus the replacement plan"
        );
    }
}
