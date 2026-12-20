import { test } from "node:test";
import assert from "node:assert/strict";
import { parseReport, changes, csv, summary, controls } from "../src/model.ts";
const row = {
  id: "IAM.1",
  status: "fail",
  resource: "Root",
  evidence: "Disabled",
};
const r = {
  schema: "cloudsentinel/1",
  account: "123456789012",
  region: "eu-central-1",
  scannedAt: "2026-10-15T10:15:30.001+00:00",
  results: [row],
  errors: [],
};
test("catalog ids are unique", () =>
  assert.equal(new Set(controls.map((c) => c.id)).size, 18));
test("schema rejects duplicates, unknown checks and invalid metadata", () => {
  for (const change of [
    { results: [row, row] },
    { schema: "v2" },
    { account: "abc" },
    { results: [{ ...row, id: "IAM.6" }] },
    { scannedAt: "yesterday" },
    { results: [{ ...row, status: "unknown" }] },
    { results: [] },
  ])
    assert.throws(() => parseReport({ ...r, ...change }));
});
test("extra fields are removed", () =>
  assert.deepEqual(parseReport({ ...r, unknown: 42 }), r));
test("incomplete data cannot yield a score", () => {
  assert.equal(summary({ ...r, errors: [{}] }).score, null);
  assert.equal(summary(r).score, 0);
  assert.equal(
    summary({ ...r, results: [row, { ...row, status: "pass" }] }).score,
    50,
  );
});
test("a missing evaluation is not a verified fix", () => {
  const p = { ...r, results: [] };
  assert.equal(changes(p, r).absent.length, 1);
  assert.equal(changes(p, r).fixed.length, 0);
  assert.equal(changes(r, p).opened.length, 1);
  assert.equal(
    changes({ ...r, results: [{ ...row, status: "pass" }] }, r).fixed.length,
    1,
  );
  assert.throws(() => changes({ ...r, region: "eu-west-1" }, r));
});
test("CSV defuses formulas and correctly escapes embedded quotes", () => {
  assert.ok(
    csv({ ...r, results: [{ ...row, resource: ' =1+"hi"' }] }).includes(
      `"' =1+""hi"""`,
    ),
  );
});
