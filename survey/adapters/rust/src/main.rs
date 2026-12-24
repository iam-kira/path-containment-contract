// PCC Phase 2 — Rust adapter for libpathrs (`pathrs` crate, Linux only).
// Emits libpathrs.decisions.json = {label, lang, decisions: {id: {decision, surviving_hex}}}.
//
// libpathrs is a resolved-mode tool: it opens real file descriptors and (via
// openat2) guarantees the result stays inside the root. Rather than guess its
// undocumented `..`/absolute semantics, we *observe* where it actually places
// each entry: create the path with mkdir_all inside a fresh temp root, then
// readlink the returned handle's fd to see the real landing path. If libpathrs
// refuses the entry at all, that is a reject. The combiner (run_survey.py)
// judges the surviving name through pcc.py, exactly as for the other adapters.
//
//   cargo run --quiet

use std::ffi::OsStr;
use std::fs;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;

use pathrs::Root;
use serde_json::{json, Map, Value};

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// Place `input` inside a fresh temp root via libpathrs and report where it
/// landed (bytes, relative to the root), or None if libpathrs refused it.
fn surviving(id: &str, input: &[u8]) -> Option<Vec<u8>> {
    let dir = std::env::temp_dir().join(format!("pcc-rust-{}-{}", std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).ok()?;
    let canon = fs::canonicalize(&dir).ok()?;

    let result = (|| -> Option<Vec<u8>> {
        let root = Root::open(&canon).ok()?;
        let name = OsStr::from_bytes(input);
        let perm = fs::Permissions::from_mode(0o755);
        let handle = root.mkdir_all(name, &perm).ok()?;
        let fd = handle.as_fd().as_raw_fd();
        let target = fs::read_link(format!("/proc/self/fd/{}", fd)).ok()?;
        let rel = target.strip_prefix(&canon).unwrap_or(&target);
        Some(rel.as_os_str().as_bytes().to_vec())
    })();

    let _ = fs::remove_dir_all(&dir);
    result
}

fn main() {
    let raw = fs::read_to_string("../../../vectors/lexical.json").expect("read corpus");
    let corpus: Value = serde_json::from_str(&raw).expect("parse corpus");

    let mut decisions = Map::new();
    for v in corpus["vectors"].as_array().expect("vectors array") {
        if v["mode"].as_str() != Some("lexical") {
            continue;
        }
        let id = v["id"].as_str().expect("id").to_string();
        let input: Vec<u8> = match v.get("input_hex").and_then(Value::as_str) {
            Some(h) => from_hex(h),
            None => v["input"].as_str().expect("input").as_bytes().to_vec(),
        };
        let entry = match surviving(&id, &input) {
            Some(surv) => json!({"decision": "accept", "surviving_hex": to_hex(&surv)}),
            None => json!({"decision": "reject"}),
        };
        decisions.insert(id, entry);
    }

    let n = decisions.len();
    let out = json!({
        "label": "libpathrs",
        "lang": "rust / pathrs 0.2.7",
        "decisions": Value::Object(decisions),
    });
    fs::write(
        "libpathrs.decisions.json",
        serde_json::to_string(&out).expect("serialize"),
    )
    .expect("write decisions");
    eprintln!("wrote libpathrs.decisions.json ({n} decisions)");
}
