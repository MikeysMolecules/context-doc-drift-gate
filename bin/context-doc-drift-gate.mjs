#!/usr/bin/env node
// context-doc-drift-gate CLI. Read only, offline. Uses process.exitCode, never calls the exit function.
import { scanPath, formatHuman, listChecks, VERSION, clean, redact } from "../src/engine.mjs";

process.stdout.on("error", (err) => { if (err && err.code === "EPIPE") process.exitCode = 0; });
process.stderr.on("error", () => { process.exitCode = 1; });

function usage() {
  return [
    "context-doc-drift-gate " + VERSION,
    "",
    "Usage: context-doc-drift-gate <snapshot.json|llms.txt|directory> [--json]",
    "       context-doc-drift-gate --list-checks [--json]",
    "",
    "Checks saved Context.dev map and scrape snapshots for llms.txt drift, conflicting limits,",
    "stale code snippets, hidden or injected instructions, and navigation bloat.",
    "Exit 0 clean, 2 findings, 1 usage or unreadable input. Read only and offline.",
    "",
  ].join("\n");
}

const args = process.argv.slice(2);
let json = false;
let target = null;
let list = false;
let stop = false;
let afterDash = false;

function failUsage(message) {
  process.exitCode = 1;
  if (json) process.stdout.write(JSON.stringify({ tool: "context-doc-drift-gate", version: VERSION, verdict: "ERROR", exit_code: 1, error: redact(clean(message)), findings: [], finding_count: 0 }) + "\n");
  else process.stderr.write("context-doc-drift-gate: " + redact(clean(message)) + "\n");
  stop = true;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (!afterDash && arg === "--") { afterDash = true; continue; }
  if (!afterDash && arg === "--json") { json = true; continue; }
  if (!afterDash && (arg === "--help" || arg === "-h")) { process.stdout.write(usage()); process.exitCode = 0; stop = true; continue; }
  if (!afterDash && (arg === "--version" || arg === "-v")) { process.stdout.write(VERSION + "\n"); process.exitCode = 0; stop = true; continue; }
  if (!afterDash && arg === "--list-checks") { list = true; continue; }
  if (!afterDash && arg.startsWith("-") && arg !== "-") { failUsage("unknown option"); continue; }
  if (target === null) target = arg;
  else failUsage("only one path is accepted");
}

if (!stop && list) {
  const out = listChecks();
  if (json) process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  else for (const c of out.checks) process.stdout.write(c.id + "  " + c.title + "\n");
  process.exitCode = 0;
  stop = true;
}

if (!stop && target === null) failUsage("a snapshot file or directory path is required");

if (!stop) {
  let result;
  try { result = scanPath(target); } catch { result = { tool: "context-doc-drift-gate", version: VERSION, verdict: "ERROR", exit_code: 1, error: "scan failed", findings: [], finding_count: 0 }; }
  process.exitCode = result.exit_code;
  if (json) process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  else if (result.exit_code === 1) process.stderr.write(formatHuman(result));
  else process.stdout.write(formatHuman(result));
}
