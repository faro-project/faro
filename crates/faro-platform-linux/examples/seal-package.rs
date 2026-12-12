//! Put a built Linux package in its signed envelope (LINUX.md §12.2), for
//! `installers/linux/build-packages.sh`.
//!
//! ```text
//! seal-package public KEY_FILE
//! seal-package seal KEY_FILE deb|rpm|pacman PACKAGE OUT
//! ```
//!
//! `KEY_FILE` holds the Linux package key's 32-byte seed as 64 hex digits
//! (a release reads the real key from the signing environment; a dry run
//! makes a throwaway one). `public` prints the public key, as the build
//! passes it in `FARO_LINUX_PACKAGE_KEY`. `seal` checks the package's
//! name, architecture and version the way the service will, before it
//! signs, so a package the updater would refuse is never published.

use ed25519_dalek::{Signer, SigningKey};
use faro_platform_linux::pkgfile::{self, PackageFormat};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("seal-package: {e}");
            ExitCode::FAILURE
        }
    }
}

fn key(path: &str) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let seed = pkgfile::parse_key(&text).ok_or_else(|| format!("{path}: not 64 hex digits"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn run(args: Vec<String>) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["public", key_file] => {
            let k = key(key_file)?;
            let hex: String = k
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("{hex}");
            Ok(())
        }
        ["seal", key_file, format, package, out] => {
            let format = match *format {
                "deb" => PackageFormat::Deb,
                "rpm" => PackageFormat::Rpm,
                "pacman" => PackageFormat::Pacman,
                f => return Err(format!("unknown format {f}")),
            };
            let version = std::env::var("FARO_VERSION")
                .map_err(|_| "set FARO_VERSION to the semver version".to_owned())?;
            let arch = std::env::var("FARO_ARCH").unwrap_or_else(|_| "x86_64".into());
            let bytes = std::fs::read(package).map_err(|e| format!("{package}: {e}"))?;
            let info = pkgfile::read_info(format, &bytes).map_err(|e| format!("{package}: {e}"))?;
            pkgfile::check_info(format, &info, &version, &arch)
                .map_err(|e| format!("{package}: {e}"))?;
            let k = key(key_file)?;
            let msg = pkgfile::signed_message(format, blake3::hash(&bytes).as_bytes());
            let sealed = pkgfile::seal_envelope(format, &k.sign(&msg).to_bytes(), &bytes);
            // Checked as the service checks it.
            let env = pkgfile::open_envelope(&sealed).map_err(|e| e.to_string())?;
            pkgfile::verify_signature(&env, &k.verifying_key().to_bytes())
                .map_err(|e| e.to_string())?;
            std::fs::write(out, &sealed).map_err(|e| format!("{out}: {e}"))?;
            Ok(())
        }
        _ => Err(
            "usage: seal-package public KEY_FILE | seal KEY_FILE deb|rpm|pacman PACKAGE OUT".into(),
        ),
    }
}
