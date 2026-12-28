// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! The README shows the example that `examples/issue_present_verify.rs` runs.

#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

#[path = "../examples/issue_present_verify.rs"]
mod example;

#[test]
fn example_runs() {
    example::main();
}

#[test]
fn readme_shows_the_example() {
    let source = include_str!("../examples/issue_present_verify.rs");
    let begin = "// README example: begin\n";
    let shown = source.split_once(begin).unwrap().1;
    let shown = shown.split_once("// README example: end").unwrap().0;
    let readme = include_str!("../README.md");
    assert!(readme.contains(&format!("```rust\n{shown}```")));
}
