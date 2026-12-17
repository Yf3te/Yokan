import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, "AutoPOCScanResults.tsx");

test("fingerprint auto POC results reuse the shared repeater modal for request debugging", () => {
  const source = readFileSync(sourcePath, "utf8");

  assert.match(source, /POCResultRepeaterModal/);
  assert.match(source, /setSelectedRequestVulnerability\(vuln\)/);
  assert.match(source, /open=\{requestDetailVisible\}/);
  assert.match(source, /vulnerability:\s*selectedRequestVulnerability\.name/);
  assert.match(source, /target:\s*selectedRequestVulnerability\.matched_at/);
});

test("fingerprint request debug action stays available when matched url exists even without raw request payload", () => {
  const source = readFileSync(sourcePath, "utf8");

  assert.match(source, /!record\.matched_at/);
  assert.match(source, /!record\.metadata\?\.matched_url/);
});

test('auto POC scan results listens to named task progress SSE events', () => {
  const source = readFileSync(sourcePath, 'utf8');

  assert.match(source, /apiService\.poc\.tasks\.getProgress\(taskId\)/);
  assert.match(source, /addEventListener\('progress'/);
  assert.match(source, /addEventListener\('done'/);
});
