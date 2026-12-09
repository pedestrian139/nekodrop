// SPDX-License-Identifier: GPL-2.0-only
//! Library root for `nekoinstall` and `nekoinstall-pack`.

pub mod archive;
pub mod upgrade;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn pack_verify_and_upgrade_selftest_pass() {
        let msg = upgrade::run_upgrade_selftest().unwrap();
        assert!(msg.contains("upgrade selftest passed"));

        // Verify round-trip self-extracting footer pack + SHA-256 verification
        let tmp = std::env::temp_dir().join(format!("nd-pack-test-{}", std::process::id()));
        let src = tmp.join("src");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("nekod.exe"), b"BINARY-A").unwrap();
        fs::write(src.join("nekotray.exe"), b"BINARY-B").unwrap();

        let stub = tmp.join("stub.exe");
        fs::write(&stub, b"MZ-FAKE-STUB").unwrap();
        let setup = tmp.join("setup.exe");

        let (count, _, _) =
            archive::pack_self_extracting(&stub, &src, &setup, "3.0.0-turbo.1", 3).unwrap();
        assert_eq!(count, 2);

        let bundle = archive::read_embedded_archive(&setup).unwrap().unwrap();
        assert_eq!(bundle.files.len(), 2);
        assert_eq!(bundle.files[0].rel_path, "nekod.exe");

        let _ = fs::remove_dir_all(&tmp);
    }
}
