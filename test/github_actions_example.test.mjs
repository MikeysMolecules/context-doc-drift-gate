// GitHub Actions workflow example tests. Offline only.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { ROOT, tmpdir } from "./helpers.mjs";

const WF = path.join(ROOT, "examples", "github-actions-context-drift-gate.yml");
const yaml = fs.readFileSync(WF, "utf8");

function loadYaml() {
  const r = spawnSync("python3", ["-c", "import json,sys,yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))"], { input: yaml, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

function runSteps(doc) {
  return doc.jobs["drift-gate"].steps.filter((s) => typeof s.run === "string");
}

test("workflow example is valid YAML with read only permissions and pinned actions", () => {
  const doc = loadYaml();
  assert.equal(doc.name, "context-doc-drift-gate");
  assert.deepEqual(doc.permissions, { contents: "read" });
  const steps = doc.jobs["drift-gate"].steps;
  const uses = steps.filter((s) => s.uses).map((s) => s.uses);
  assert.equal(uses.length, 2);
  for (const u of uses) assert.match(u, /^actions\/(checkout|setup-node)@[0-9a-f]{40}$/, u);
  const checkout = steps.find((s) => s.uses && s.uses.startsWith("actions/checkout@"));
  assert.equal(checkout.with["persist-credentials"], false);
  assert.ok(doc.jobs["drift-gate"]["timeout-minutes"] <= 15);
  for (const s of steps) assert.equal(s.permissions, undefined);
});

test("workflow example runs the offline checker on saved Context.dev snapshots and does not swallow failures", () => {
  const doc = loadYaml();
  const runs = runSteps(doc);
  assert.equal(runs.length, 1);
  const script = runs[0].run;
  assert.match(script, /node tools\/context-doc-drift-gate\/bin\/context-doc-drift-gate\.mjs snapshots\b/);
  assert.match(script, /set -euo pipefail/);
  assert.ok(!/\|\|\s*true|continue-on-error/.test(yaml), "failures must not be ignored");
  assert.ok(!/\$\{\{/.test(script), "no event expressions inside the shell script");
  assert.ok(!/secrets\./.test(yaml), "no secrets referenced");
  assert.ok(!/curl|wget|https?:\/\//.test(script), "the check step makes no network calls");
});

test("workflow example is linked from the README", () => {
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.match(readme, /examples\/github-actions-context-drift-gate\.yml/);
});

test("workflow command exits 0 on clean saved snapshots and 2 on snapshots with findings, and the step fails on 2", () => {
  const doc = loadYaml();
  const script = runSteps(doc)[0].run;
  const dir = tmpdir();
  try {
    fs.mkdirSync(path.join(dir, "tools"), { recursive: true });
    fs.cpSync(ROOT, path.join(dir, "tools", "context-doc-drift-gate"), {
      recursive: true,
      filter: (src) => !/[\\/](\.git|_work|proof|node_modules)([\\/]|$)/.test(src),
    });
    fs.mkdirSync(path.join(dir, "snapshots"));
    fs.copyFileSync(path.join(ROOT, "fixtures", "clean_snapshot.json"), path.join(dir, "snapshots", "clean_snapshot.json"));
    const clean = spawnSync("bash", ["-c", script], { cwd: dir, encoding: "utf8", timeout: 60000 });
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);

    for (const name of ["drifted_snapshot.json", "poisoned_snapshot.json", "real_context_dev_docs_sample.json"]) {
      fs.copyFileSync(path.join(ROOT, "fixtures", name), path.join(dir, "snapshots", name));
      const bad = spawnSync("bash", ["-c", script], { cwd: dir, encoding: "utf8", timeout: 60000 });
      assert.equal(bad.status, 2, name + " exit " + bad.status + " " + bad.stderr);
      fs.rmSync(path.join(dir, "snapshots", name));
    }

    fs.writeFileSync(path.join(dir, "snapshots", "broken.json"), "{ not json");
    const broken = spawnSync("bash", ["-c", script], { cwd: dir, encoding: "utf8", timeout: 60000 });
    assert.notEqual(broken.status, 0, "rejected input must fail the step");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("repository stays Context.dev only, with no other search provider named", () => {
  const skip = new Set([".git", "_work", "proof", "node_modules"]);
  const hits = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (skip.has(e.name)) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.(mjs|js|md|json|yml|yaml|html|txt)$/.test(e.name)) {
        const text = fs.readFileSync(p, "utf8");
        if (new RegExp("\\b" + "e" + "xa" + "\\b|" + "e" + "xa" + "\\.ai", "i").test(text)) hits.push(path.relative(ROOT, p));
      }
    }
  };
  walk(ROOT);
  assert.deepEqual(hits, []);
});
