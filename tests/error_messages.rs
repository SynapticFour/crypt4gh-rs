// SPDX-License-Identifier: Apache-2.0
//! An error message must not carry the payload it failed on.
//!
//! `UnableToDecryptBlock` holds the block, and printing that block with `{:?}` rendered one
//! failed 64 KiB segment as about 290 kB of decimal numbers. A consumer that logged the error
//! wrote that to its log for every failure. The bytes are still in the variant for anyone who
//! matches it; they are just not in the message.

use crypt4gh::error::Crypt4GHError;

#[test]
fn a_failed_block_is_reported_by_size_and_reason_not_by_its_bytes() {
    let block = vec![0xABu8; 65_536];
    let err = Crypt4GHError::UnableToDecryptBlock(block, "bad MAC".to_string());
    let text = err.to_string();

    assert!(
        text.len() < 200,
        "the message carries the block: {} characters",
        text.len()
    );
    assert!(text.contains("65536"), "the size is missing: {text}");
    assert!(text.contains("bad MAC"), "the reason is missing: {text}");
    assert!(
        !text.contains("171, 171"),
        "the block's bytes are still in the message: {text}"
    );
}

#[test]
fn an_empty_block_still_reports_a_reason() {
    let err = Crypt4GHError::UnableToDecryptBlock(Vec::new(), "truncated header".to_string());
    let text = err.to_string();
    assert!(text.contains("0 bytes"), "{text}");
    assert!(text.contains("truncated header"), "{text}");
}
