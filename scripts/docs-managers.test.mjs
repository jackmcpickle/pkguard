// The README and site/public/llms-full.txt are hand-written, so nothing
// regenerates them when a manager is added. The catalog is dumped from the
// binary (and CI keeps it fresh), so it is the source of truth these tests
// hold the prose to.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

const catalog = JSON.parse(read("site/src/generated/catalog.json"));
const readme = read("README.md");
const llms = read("site/public/llms-full.txt");
const ported = catalog.managers.filter((m) => m.ported);

function section(doc, heading) {
  const start = doc.indexOf(`\n## ${heading}\n`);
  assert.notEqual(start, -1, `README has no "## ${heading}" section`);
  const end = doc.indexOf("\n## ", start + 1);
  return doc.slice(start, end === -1 ? undefined : end);
}

const mentions = (doc, name) => new RegExp(`\\b${name}\\b`, "i").test(doc);

test("the catalog lists the managers these checks rely on", () => {
  assert.ok(ported.length >= 12, `only ${ported.length} ported managers in the catalog`);
});

test("every ported manager has a README 'What it checks' section", () => {
  const checks = section(readme, "What it checks");
  const missing = ported
    .map((m) => m.name)
    .filter((name) => !new RegExp(`^For ${name}\\b`, "im").test(checks));
  assert.deepEqual(missing, [], `add a "For <manager>" paragraph and table for: ${missing.join(", ")}`);
});

test("every manager that --fix writes has a row in the README --fix table", () => {
  const fix = section(readme, "What `--fix` writes");
  const missing = ported
    .filter((m) => m.writeConfigName)
    .map((m) => m.name)
    .filter((name) => !new RegExp(`^\\| ${name} \\|`, "im").test(fix));
  assert.deepEqual(missing, [], `missing --fix rows: ${missing.join(", ")}`);
});

test("every audit binary is listed in the README install section", () => {
  const install = section(readme, "Install");
  const missing = [...new Set(ported.map((m) => m.binary).filter(Boolean))].filter(
    (binary) => !install.includes(`\`${binary}\``),
  );
  assert.deepEqual(missing, [], `list these audit binaries under Install: ${missing.join(", ")}`);
});

test("llms-full.txt names every manager", () => {
  const missing = catalog.managers.map((m) => m.name).filter((name) => !mentions(llms, name));
  assert.deepEqual(missing, [], `site/public/llms-full.txt never mentions: ${missing.join(", ")}`);
});
