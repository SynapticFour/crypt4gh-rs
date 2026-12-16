// SPDX-License-Identifier: Apache-2.0
//! Command-line behaviour that could expose or lose data: key file permissions, empty ranges,
//! missing recipients and the default key paths. Each test works in its own directory.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Dir(PathBuf);

impl Dir {
	fn new(name: &str) -> Self {
		let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli_safety_{name}"));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		Self(dir)
	}

	fn run(&self, args: &[&str], input: &[u8]) -> Output {
		let mut child = Command::new(env!("CARGO_BIN_EXE_crypt4gh"))
			.args(args)
			.current_dir(&self.0)
			.env("HOME", &self.0)
			.env("C4GH_PASSPHRASE", "")
			.env_remove("C4GH_SECRET_KEY")
			.env_remove("SK")
			.env_remove("PK")
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.stderr(Stdio::piped())
			.spawn()
			.unwrap();
		// A command that fails early may close its input first.
		let _ = child.stdin.take().unwrap().write_all(input);
		child.wait_with_output().unwrap()
	}

	fn keygen(&self, name: &str) {
		let (sk, pk) = (format!("{name}.sec"), format!("{name}.pub"));
		let out = self.run(&["keygen", "--nocrypt", "--sk", &sk, "--pk", &pk], b"");
		assert!(out.status.success(), "{out:?}");
	}
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_a_new_private_key() {
	use std::os::unix::fs::PermissionsExt;

	let dir = Dir::new("key_mode");
	dir.keygen("a");
	assert_eq!(mode(&dir.0.join("a.sec")), 0o600);

	// `generate_keys` writing over an existing, readable file.
	let (sk, pk) = (dir.0.join("b.sec"), dir.0.join("b.pub"));
	std::fs::write(&sk, "old").unwrap();
	std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
	crypt4gh::keys::generate_keys(sk.clone(), pk, Ok(String::new()), None).unwrap();
	assert_eq!(mode(&sk), 0o600);
	assert!(crypt4gh::keys::get_private_key(sk, Ok(String::new())).is_ok());
}

#[test]
fn an_unwritable_key_path_is_an_error_not_a_panic() {
	let dir = Dir::new("unwritable");
	let res = crypt4gh::keys::generate_keys(
		dir.0.join("missing/a.sec"),
		dir.0.join("missing/a.pub"),
		Ok(String::new()),
		None,
	);
	assert!(matches!(res, Err(crypt4gh::error::Crypt4GHError::UnableToWrite(_))));
}

#[test]
fn an_empty_range_encrypts_nothing() {
	let dir = Dir::new("empty_range");
	dir.keygen("a");
	let encrypt = |range| dir.run(&["encrypt", "--recipient_pk", "a.pub", "--range", range], &[7; 100]);

	let out = encrypt("10-11");
	assert!(!out.status.success());
	assert!(out.stdout.is_empty());

	let out = encrypt("10-12");
	assert!(out.status.success(), "{out:?}");
	let out = dir.run(&["decrypt", "--sk", "a.sec"], &out.stdout);
	assert_eq!(out.stdout, [7]);
}

#[test]
fn a_missing_recipient_is_an_error() {
	let dir = Dir::new("missing_recipient");
	dir.keygen("a");
	let out = dir.run(&["encrypt", "--recipient_pk", "a.pub", "typo.pub"], b"secret");
	assert!(!out.status.success());
	assert!(out.stdout.is_empty());
	assert!(String::from_utf8_lossy(&out.stderr).contains("typo.pub"), "{out:?}");
}

#[cfg(unix)]
#[test]
fn default_key_paths_are_in_the_home_directory() {
	let dir = Dir::new("home");
	let out = dir.run(&["keygen", "--nocrypt"], b"");
	assert!(out.status.success(), "{out:?}");
	assert_eq!(mode(&dir.0.join(".c4gh")), 0o700);
	assert_eq!(mode(&dir.0.join(".c4gh/key")), 0o600);
	assert!(dir.0.join(".c4gh/key.pub").is_file());
	assert!(!dir.0.join("~").exists());
}
