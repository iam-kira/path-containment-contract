// PCC Phase 2 — Node adapters. Emits one decisions file per library:
//   <lib>.decisions.json = {label, lang, decisions: {id: {decision, surviving_hex}}}
// The combiner (survey/run_survey.py) judges the surviving names through pcc.py,
// so these adapters only report what the library did (accept/reject + output).
//
//   npm install && node run.mjs

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sanitize from "sanitize-filename";

const here = path.dirname(fileURLToPath(import.meta.url));
const corpus = JSON.parse(
  fs.readFileSync(path.join(here, "..", "..", "..", "vectors", "lexical.json"), "utf8"),
);
const ROOT = "/root";
const hex = (s) => Buffer.from(s, "utf8").toString("hex");

function inputString(v) {
  // A real Node program receives a decoded JS string; non-UTF-8 bytes become U+FFFD.
  return v.input_hex ? Buffer.from(v.input_hex, "hex").toString("utf8") : v.input;
}

// sanitize-filename: a single-filename sanitizer. Never throws; it rewrites.
function sanitizeDecision(name) {
  const out = sanitize(name);
  return { decision: "accept", surviving_hex: hex(out) };
}

// The common copy-pasted containment guard: resolve under root, require the
// result to stay within root. Pinned to POSIX semantics (typical server).
function resolveGuardDecision(name) {
  const resolved = path.posix.resolve(ROOT, name);
  if (resolved === ROOT || resolved.startsWith(ROOT + "/")) {
    return { decision: "accept", surviving_hex: hex(resolved.slice(ROOT.length + 1)) };
  }
  return { decision: "reject", surviving_hex: null };
}

function build(label, fn) {
  const decisions = {};
  for (const v of corpus.vectors) {
    if (v.mode !== "lexical") continue;
    decisions[v.id] = fn(inputString(v));
  }
  const file = path.join(here, `${label}.decisions.json`);
  fs.writeFileSync(file, JSON.stringify({ label, lang: `node ${process.version}`, decisions }, null, 0));
  console.log(`wrote ${path.basename(file)} (${Object.keys(decisions).length} decisions)`);
}

build("sanitize-filename", sanitizeDecision);
build("path.resolve guard (posix)", resolveGuardDecision);
