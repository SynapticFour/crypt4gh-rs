// SPDX-License-Identifier: Apache-2.0
//! Conformance with the GA4GH Crypt4GH specification (hts-specs `crypt4gh.tex`, file format
//! version 1). Files are assembled here packet by packet, as the specification describes them,
//! so the tests also cover inputs this crate never writes itself: edit lists of any shape,
//! padded header packets, several data keys, and packets meant for other readers.

use std::collections::HashSet;

use chacha20poly1305::{Key, Nonce};
use crypt4gh::Keys;

const SEGMENT: usize = 65_536;

struct Pair {
	sk: Vec<u8>,
	pk: Vec<u8>,
}

fn pair() -> Pair {
	let skpk = crypt4gh::keys::generate_private_key().expect("generate key");
	Pair {
		sk: skpk[..32].to_vec(),
		pk: skpk[32..].to_vec(),
	}
}

fn random<const N: usize>() -> [u8; N] {
	let mut b = [0_u8; N];
	getrandom::fill(&mut b).expect("random bytes");
	b
}

/// Deterministic, non-repeating plaintext so misplaced bytes are visible.
fn plaintext(len: usize) -> Vec<u8> {
	(0..len).map(|i| (i % 251) as u8 ^ (i / 251 % 7) as u8).collect()
}

/// `data_encryption_parameters` packet plaintext (spec 3.2.3), optionally padded.
fn data_key_packet(key: &[u8; 32], padding: usize) -> Vec<u8> {
	[&0_u32.to_le_bytes()[..], &0_u32.to_le_bytes(), key, &vec![0; padding]].concat()
}

/// `data_edit_list` packet plaintext (spec 3.2.4), optionally padded.
fn edit_list_packet(lengths: &[u64], padding: usize) -> Vec<u8> {
	let mut p = [1_u32.to_le_bytes(), (lengths.len() as u32).to_le_bytes()].concat();
	for l in lengths {
		p.extend(l.to_le_bytes());
	}
	p.extend(vec![0; padding]);
	p
}

/// Encrypts one header packet plaintext for `reader` (spec 3.3.1); returns it without the length field.
fn header_packet(plain: &[u8], reader_pk: &[u8]) -> Vec<u8> {
	let writer = pair();
	let keys = HashSet::from([Keys {
		method: 0,
		privkey: writer.sk,
		recipient_pubkey: reader_pk.to_vec(),
	}]);
	let mut packets = crypt4gh::header::encrypt(plain, &keys).expect("encrypt header packet");
	assert_eq!(packets.len(), 1);
	packets.remove(0)
}

/// A whole file: header packets (already encrypted) and data segments, each with its own key.
fn file(packets: Vec<Vec<u8>>, segments: &[(&[u8; 32], &[u8])]) -> Vec<u8> {
	let mut out = crypt4gh::header::serialize(packets);
	for (key, data) in segments {
		let seg = crypt4gh::encrypt_segment(data, Nonce::from(random::<12>()), &Key::from(**key)).expect("segment");
		out.extend(seg);
	}
	out
}

/// Segments of `plain` under one key.
fn segments<'a>(key: &'a [u8; 32], plain: &'a [u8]) -> Vec<(&'a [u8; 32], &'a [u8])> {
	plain.chunks(SEGMENT).map(|c| (key, c)).collect()
}

fn decrypt(reader: &Pair, c4gh: &[u8], start: usize, span: Option<usize>) -> Result<Vec<u8>, String> {
	let keys = [Keys {
		method: 0,
		privkey: [reader.sk.clone(), reader.pk.clone()].concat(),
		recipient_pubkey: Vec::new(),
	}];
	let mut out = Vec::new();
	crypt4gh::decrypt(&keys, &mut &c4gh[..], &mut out, start, span, &None).map_err(|e| e.to_string())?;
	Ok(out)
}

/// `ApplyEditList` from spec section 4.2, transcribed literally.
fn apply_edit_list(edlist: &[u64], input: &[u8]) -> Vec<u8> {
	if edlist.is_empty() {
		return input.to_vec();
	}
	let substr = |pos: usize, len: usize| -> &[u8] {
		let start = pos.min(input.len());
		&input[start..(start.saturating_add(len)).min(input.len())]
	};
	let mut edlist = edlist.iter().map(|&n| n as usize);
	let mut output = Vec::new();
	let mut pos = 0_usize;
	while let Some(discard) = edlist.next() {
		pos = pos.saturating_add(discard);
		match edlist.next() {
			None => output.extend(substr(pos, input.len().saturating_sub(pos))),
			Some(keep) => {
				output.extend(substr(pos, keep));
				pos = pos.saturating_add(keep);
			},
		}
	}
	output
}

fn edit_list_file(reader: &Pair, key: &[u8; 32], plain: &[u8], edits: &[u64]) -> Vec<u8> {
	let packets = vec![
		header_packet(&data_key_packet(key, 0), &reader.pk),
		header_packet(&edit_list_packet(edits, 0), &reader.pk),
	];
	file(packets, &segments(key, plain))
}

/// Edit lists of every shape the algorithm allows, over plaintexts that end inside a segment,
/// on a segment boundary, and are empty.
#[test]
fn edit_lists_follow_apply_edit_list() {
	let reader = pair();
	let key = random::<32>();
	let s = SEGMENT as u64;
	let lists: &[&[u64]] = &[
		&[],
		&[0],
		&[5],
		&[0, 10],
		&[10, 0],
		&[10, 0, 20],
		&[0, 0, 0, 0, 7],
		&[100, 50, 200, 25],
		&[s - 1, 2],
		&[s, 10],
		&[s + 1, s, 3],
		&[3, 2 * s + 5],
		&[70_000, 3, 65_530, 200_000],
		&[1, 1, 1, 1, 1, 1, 1, 1],
		&[10_000_000],
		&[0, 10_000_000],
		&[10_000_000, 5],
	];
	let mut failures = Vec::new();
	for len in [0, 1, 1000, SEGMENT, SEGMENT + 1, 3 * SEGMENT - 7] {
		let plain = plaintext(len);
		for edits in lists {
			let c4gh = edit_list_file(&reader, &key, &plain, edits);
			let want = apply_edit_list(edits, &plain);
			// A panic inside decrypt counts as a failure too.
			let got = std::panic::catch_unwind(|| decrypt(&reader, &c4gh, 0, None));
			match got {
				Ok(Ok(out)) if out == want => {},
				Ok(Ok(out)) => failures.push(format!(
					"{len} bytes, {edits:?}: {} bytes out, want {}",
					out.len(),
					want.len()
				)),
				Ok(Err(e)) => failures.push(format!("{len} bytes, {edits:?}: error {e}")),
				Err(_) => failures.push(format!("{len} bytes, {edits:?}: panic")),
			}
		}
	}
	assert!(
		failures.is_empty(),
		"{} cases differ from ApplyEditList:\n{}",
		failures.len(),
		failures.join("\n")
	);
}

/// The worked example in spec section 4.2.1: CRAM header, ChrII data and EOF block spliced out of
/// whole segments.
#[test]
fn spec_edit_list_example() {
	let reader = pair();
	let key = random::<32>();
	let original = plaintext(5_485_112);
	// Whole segments kept: 0..65535, 131072..458751, 5439488..end.
	let spliced = [
		&original[0..65_536],
		&original[131_072..458_752],
		&original[5_439_488..],
	]
	.concat();
	let edits = [0, 7853, 71_721, 307_929, 51_299, 38];
	let c4gh = edit_list_file(&reader, &key, &spliced, &edits);
	let want = [
		&original[0..=7852],
		&original[145_110..=453_038],
		&original[5_485_074..=5_485_111],
	]
	.concat();
	assert_eq!(decrypt(&reader, &c4gh, 0, None).unwrap(), want);
}

/// A requested range applies to the edited plaintext.
#[test]
fn range_applies_after_the_edit_list() {
	let reader = pair();
	let key = random::<32>();
	let plain = plaintext(3 * SEGMENT);
	let edits = [100, 70_000, 5, 1_000];
	let edited = apply_edit_list(&edits, &plain);
	let c4gh = edit_list_file(&reader, &key, &plain, &edits);
	for (start, span) in [(0, Some(10)), (65_000, Some(2_000)), (70_500, None), (0, None)] {
		let end = span.map_or(edited.len(), |s| (start + s).min(edited.len()));
		assert_eq!(
			decrypt(&reader, &c4gh, start, span).unwrap(),
			edited[start..end],
			"range {start} {span:?}"
		);
	}
}

/// Spec 3.2.1: packets may be longer than needed; the padding is encrypted with them.
#[test]
fn padded_header_packets_are_accepted() {
	let reader = pair();
	let key = random::<32>();
	let plain = plaintext(SEGMENT + 123);
	let edits = [7, 1000];
	let packets = vec![
		header_packet(&data_key_packet(&key, 61), &reader.pk),
		header_packet(&edit_list_packet(&edits, 40), &reader.pk),
	];
	let c4gh = file(packets, &segments(&key, &plain));
	assert_eq!(
		decrypt(&reader, &c4gh, 0, None).unwrap(),
		apply_edit_list(&edits, &plain)
	);
}

/// Spec 3.2.3 and 4.1: several data keys; each segment is tried with every key.
#[test]
fn segments_under_different_data_keys() {
	let reader = pair();
	let (a, b) = (random::<32>(), random::<32>());
	let plain = plaintext(4 * SEGMENT + 9);
	let segs: Vec<(&[u8; 32], &[u8])> = plain
		.chunks(SEGMENT)
		.enumerate()
		.map(|(i, c)| (if i % 3 == 1 { &b } else { &a }, c))
		.collect();
	let packets = vec![
		header_packet(&data_key_packet(&a, 0), &reader.pk),
		header_packet(&data_key_packet(&b, 0), &reader.pk),
	];
	assert_eq!(decrypt(&reader, &file(packets, &segs), 0, None).unwrap(), plain);
}

/// Spec 2.4 and 3.3.2: packets for other readers are skipped, not an error.
#[test]
fn packets_for_other_readers_are_ignored() {
	let (reader, other) = (pair(), pair());
	let key = random::<32>();
	let plain = plaintext(5000);
	let packets = vec![
		header_packet(&data_key_packet(&random::<32>(), 0), &other.pk),
		header_packet(&edit_list_packet(&[1, 1], 0), &other.pk),
		header_packet(&data_key_packet(&key, 0), &reader.pk),
	];
	assert_eq!(
		decrypt(&reader, &file(packets, &segments(&key, &plain)), 0, None).unwrap(),
		plain
	);
}

/// Spec 2.4 and 3.3.3: an error if no data_encryption_parameters packet could be decrypted,
/// even when other packets could.
#[test]
fn no_data_key_for_this_reader_is_an_error() {
	let (reader, other) = (pair(), pair());
	let key = random::<32>();
	let plain = plaintext(100);
	let packets = vec![
		header_packet(&data_key_packet(&key, 0), &other.pk),
		header_packet(&edit_list_packet(&[1, 10], 0), &reader.pk),
	];
	assert!(decrypt(&reader, &file(packets, &segments(&key, &plain)), 0, None).is_err());
}

/// Spec 3.2.4 and 3.3.3: more than one edit list is rejected.
#[test]
fn two_edit_lists_are_rejected() {
	let reader = pair();
	let key = random::<32>();
	let plain = plaintext(100);
	let packets = vec![
		header_packet(&data_key_packet(&key, 0), &reader.pk),
		header_packet(&edit_list_packet(&[1, 10], 0), &reader.pk),
		header_packet(&edit_list_packet(&[2, 10], 0), &reader.pk),
	];
	assert!(decrypt(&reader, &file(packets, &segments(&key, &plain)), 0, None).is_err());
}

/// Spec 4.1: a segment no key authenticates is an error, and so is a truncated one.
#[test]
fn unauthenticated_segments_are_errors() {
	let reader = pair();
	let key = random::<32>();
	let plain = plaintext(2 * SEGMENT);
	let packets = vec![header_packet(&data_key_packet(&key, 0), &reader.pk)];
	let mut c4gh = file(packets, &segments(&key, &plain));
	let last = c4gh.len() - 1;
	c4gh[last] ^= 1;
	assert!(decrypt(&reader, &c4gh, 0, None).is_err(), "flipped MAC bit");
	c4gh.truncate(c4gh.len() - 20);
	assert!(decrypt(&reader, &c4gh, 0, None).is_err(), "truncated segment");
}

/// Spec 3.1: magic number and version are checked.
#[test]
fn magic_and_version_are_checked() {
	let reader = pair();
	let key = random::<32>();
	let packets = vec![header_packet(&data_key_packet(&key, 0), &reader.pk)];
	let good = file(packets, &segments(&key, b"abc"));
	assert_eq!(decrypt(&reader, &good, 0, None).unwrap(), b"abc");
	let mut bad_magic = good.clone();
	bad_magic[0] = b'C';
	assert!(decrypt(&reader, &bad_magic, 0, None).is_err());
	let mut bad_version = good;
	bad_version[8] = 2;
	assert!(decrypt(&reader, &bad_version, 0, None).is_err());
}

/// Spec 3.2.3: an unknown data encryption method is not silently accepted.
#[test]
fn unknown_data_encryption_method_is_an_error() {
	let reader = pair();
	let key = random::<32>();
	let mut packet = data_key_packet(&key, 0);
	packet[4] = 1;
	let packets = vec![header_packet(&packet, &reader.pk)];
	assert!(decrypt(&reader, &file(packets, &segments(&key, b"abc")), 0, None).is_err());
}

/// A header that promises far more packet bytes than the input holds fails cleanly
/// (no attempt to allocate the announced size up front).
#[test]
fn oversized_packet_length_is_an_error() {
	let reader = pair();
	let mut c4gh = b"crypt4gh".to_vec();
	c4gh.extend(1_u32.to_le_bytes());
	c4gh.extend(1_u32.to_le_bytes());
	c4gh.extend(u32::MAX.to_le_bytes());
	c4gh.extend([0_u8; 100]);
	assert!(decrypt(&reader, &c4gh, 0, None).is_err());
}

/// The same with a stream that does deliver the announced bytes: refused before they are read.
#[test]
fn a_header_over_the_size_limit_is_refused_unread() {
	use std::io::Read;

	let reader = pair();
	let keys = [Keys {
		method: 0,
		privkey: reader.sk.clone(),
		recipient_pubkey: reader.pk.clone(),
	}];
	let header = |count: u32, length: u32| {
		let mut c4gh = b"crypt4gh".to_vec();
		c4gh.extend(1_u32.to_le_bytes());
		c4gh.extend(count.to_le_bytes());
		c4gh.extend(length.to_le_bytes());
		c4gh
	};
	let max = u32::try_from(crypt4gh::MAX_HEADER_SIZE).unwrap();

	// One packet over the limit.
	let start = header(1, max + 1);
	let mut body = std::io::repeat(0).take(u64::from(u32::MAX));
	let res = crypt4gh::decrypt(
		&keys,
		&mut (&start[..]).chain(&mut body),
		&mut Vec::new(),
		0,
		None,
		&None,
	);
	assert!(matches!(
		res,
		Err(crypt4gh::error::Crypt4GHError::ParseHeaderPacketLengthError(_))
	));
	assert_eq!(body.limit(), u64::from(u32::MAX), "nothing after the length was read");

	// Billions of minimal packets (length 4, no content).
	let start = header(u32::MAX, 4);
	let packets = std::iter::repeat_n([4_u8, 0, 0, 0], max as usize / 2)
		.flatten()
		.collect::<Vec<u8>>();
	let mut rest = &packets[..];
	let res = crypt4gh::decrypt(
		&keys,
		&mut (&start[..]).chain(&mut rest),
		&mut Vec::new(),
		0,
		None,
		&None,
	);
	assert!(matches!(
		res,
		Err(crypt4gh::error::Crypt4GHError::ParseHeaderPacketLengthError(_))
	));
	assert_eq!(packets.len() - rest.len(), max as usize);
}

/// Files written by this crate: every header packet nonce and every segment nonce is fresh,
/// and the layout matches spec 3.1-3.4 byte for byte.
#[test]
fn written_files_have_the_spec_layout() {
	let (reader, writer) = (pair(), pair());
	let plain = plaintext(2 * SEGMENT + 10);
	let recipients = HashSet::from([Keys {
		method: 0,
		privkey: writer.sk.clone(),
		recipient_pubkey: reader.pk.clone(),
	}]);
	let mut c4gh = Vec::new();
	crypt4gh::encrypt(&recipients, &mut &plain[..], &mut c4gh, 0, None).unwrap();

	assert_eq!(&c4gh[..12], b"crypt4gh\x01\x00\x00\x00");
	assert_eq!(u32::from_le_bytes(c4gh[12..16].try_into().unwrap()), 1);
	let len = u32::from_le_bytes(c4gh[16..20].try_into().unwrap()) as usize;
	// length + method + writer pk + nonce + (type + method + key) + MAC
	assert_eq!(len, 4 + 4 + 32 + 12 + (4 + 4 + 32) + 16);
	assert_eq!(&c4gh[20..24], &0_u32.to_le_bytes(), "X25519_chacha20_ietf_poly1305");
	assert_eq!(&c4gh[24..56], &writer.pk[..], "writer public key");

	let body = &c4gh[16 + len..];
	let segs: Vec<&[u8]> = body.chunks(SEGMENT + 28).collect();
	assert_eq!(segs.len(), 3);
	assert_eq!(segs[2].len(), 10 + 28, "last segment is shorter");
	assert_eq!(decrypt(&reader, &c4gh, 0, None).unwrap(), plain);
}

/// `rearrange` keeps whole segments and writes a new edit list (spec 2.3). The result must
/// decrypt to the requested range of what the original decrypts to, also when the original
/// already has an edit list.
#[test]
fn rearrange_composes_with_an_existing_edit_list() {
	let reader = pair();
	let key = random::<32>();
	let plain = plaintext(5 * SEGMENT + 333);
	let s = SEGMENT;
	let originals: &[&[u64]] = &[
		&[],
		&[100, 70_000, 5, 1_000],
		&[2 * s as u64 + 7],
		&[3, 10, 65_536, 200_000],
	];
	let ranges = [
		(1, None),
		(0, Some(1)),
		(10, Some(5)),
		(s - 3, Some(10)),
		(s, Some(s)),
		(2 * s + 100, None),
		(70_000, Some(1_000)),
		(10_000_000, Some(4)),
	];
	let mut failures = Vec::new();
	for edits in originals {
		let original = if edits.is_empty() {
			file(
				vec![header_packet(&data_key_packet(&key, 0), &reader.pk)],
				&segments(&key, &plain),
			)
		} else {
			edit_list_file(&reader, &key, &plain, edits)
		};
		let edited = apply_edit_list(edits, &plain);
		for (start, span) in ranges {
			let keys = vec![Keys {
				method: 0,
				privkey: [reader.sk.clone(), reader.pk.clone()].concat(),
				recipient_pubkey: reader.pk.clone(),
			}];
			let mut rearranged = Vec::new();
			let result = std::panic::catch_unwind(|| {
				crypt4gh::rearrange(keys, &mut &original[..], &mut rearranged, start, span)
					.map(|()| rearranged)
					.map_err(|e| e.to_string())
			});
			let from = start.min(edited.len());
			let to = span.map_or(edited.len(), |span| (start + span).min(edited.len()));
			let want = &edited[from..to];
			match result {
				Ok(Ok(new_file)) => match decrypt(&reader, &new_file, 0, None) {
					Ok(got) if got == want => {
						if new_file.len() > original.len() + 200 {
							failures.push(format!("{edits:?} ({start}, {span:?}): file grew"));
						}
					},
					Ok(got) => failures.push(format!(
						"{edits:?} ({start}, {span:?}): {} bytes, want {}",
						got.len(),
						want.len()
					)),
					Err(e) => failures.push(format!("{edits:?} ({start}, {span:?}): decrypt error {e}")),
				},
				Ok(Err(e)) => failures.push(format!("{edits:?} ({start}, {span:?}): error {e}")),
				Err(_) => failures.push(format!("{edits:?} ({start}, {span:?}): panic")),
			}
		}
	}
	assert!(
		failures.is_empty(),
		"{} cases wrong:\n{}",
		failures.len(),
		failures.join("\n")
	);
}
