//! The note version of a stake key set: the manifest line that fixes it and the programs it selects.

use stake_air::{
    create::create_program_v,
    exit::{envelope_ct, exit_program_v, ENVELOPE_CT},
    suite::{manifest, params_line, MANIFEST},
};
use z0_stake::StakeParams;

fn pinned(text: &str) -> Result<StakeParams, String> {
    let dir = std::env::temp_dir().join(format!("stake-air-note-version-{}-{}", std::process::id(), payment_air::suite::sha3_hex(text.as_bytes())));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(MANIFEST), text).unwrap();
    let r = manifest(&dir, &payment_air::suite::sha3_hex(text.as_bytes())).map(|(p, _)| p);
    let _ = std::fs::remove_dir_all(&dir);
    r
}

#[test]
fn manifest_params_line_carries_the_note_version() {
    let key = format!("attest {} vk_attest.bin\n", "ab".repeat(64));
    let main = StakeParams::from_emission(z0_core::EmissionParams::main());
    // The lines written before the note version existed are unchanged.
    assert_eq!(params_line(&StakeParams::DEV), None);
    assert_eq!(params_line(&main).as_deref(), Some("params 2880 20160\n"));
    assert_eq!(params_line(&main.with_note_version(3)).as_deref(), Some("params 2880 20160 3\n"));
    assert_eq!(params_line(&StakeParams::DEV.with_note_version(3)).as_deref(), Some("params 1440 10080 3\n"));
    for p in [StakeParams::DEV, main, main.with_note_version(3), StakeParams::DEV.with_note_version(3)] {
        let text = format!("{}{key}", params_line(&p).unwrap_or_default());
        assert_eq!(pinned(&text), Ok(p), "{text}");
    }
    // One manifest text per parameter set, and only the note versions that exist.
    for line in ["params 1440 10080", "params 2880 20160 2", "params 2880 20160 4", "params 2880 20160 3 3", "params 2880 20160 x"] {
        assert!(pinned(&format!("{line}\n{key}")).is_err(), "{line}");
    }
}

#[test]
fn programs_follow_the_note_version() {
    assert_eq!((envelope_ct(2), envelope_ct(3)), (ENVELOPE_CT, ENVELOPE_CT + 8));
    assert_eq!((exit_program_v(2).1.note_version, exit_program_v(3).1.note_version), (2, 3));
    assert_eq!((create_program_v(1, 2).1.note_version, create_program_v(2, 3).1.note_version), (2, 3));
    assert!(std::panic::catch_unwind(|| exit_program_v(4)).is_err());
    assert!(std::panic::catch_unwind(|| create_program_v(1, 1)).is_err());
}
