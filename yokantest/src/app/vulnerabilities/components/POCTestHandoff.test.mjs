import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const generatorSource = readFileSync(
  path.join(currentDir, 'POCGenerator.tsx'),
  'utf8',
);
const engineSource = readFileSync(
  path.join(currentDir, 'VulnerabilityEngine.tsx'),
  'utf8',
);

test('POC generator hands generated YAML to POC test engine', () => {
  assert.match(generatorSource, /form\.getFieldsValue\(\) as POCFormData/);
  assert.match(
    generatorSource,
    /const testContent = generateYAML\(currentFormData,\s*sanitizedSteps\)/,
  );
  assert.match(
    generatorSource,
    /localStorage\.setItem\("poc_test_content",\s*testContent\)/,
  );
  assert.match(
    generatorSource,
    /localStorage\.setItem\("poc_test_info",\s*JSON\.stringify\(testInfo\)\)/,
  );
  assert.match(
    generatorSource,
    /new CustomEvent\("switchToTab",\s*\{\s*detail:\s*"engine"\s*\}\)/s,
  );
  assert.match(
    generatorSource,
    /new CustomEvent\("pocTestContentReady",\s*\{\s*detail:\s*\{\s*content:\s*testContent,\s*info:\s*testInfo\s*\}/s,
  );
});

test('POC test engine loads handoff after IndexedDB hydration and submits poc_content', () => {
  assert.match(engineSource, /const POC_TEST_CONTENT_KEY = "poc_test_content"/);
  assert.match(engineSource, /const POC_TEST_INFO_KEY = "poc_test_info"/);
  assert.match(engineSource, /pocContentMeta\] = usePersistentStateEx/);
  assert.match(
    engineSource,
    /if \(!pocContentMeta\.hydrated \|\| typeof window === "undefined"\)/,
  );
  assert.match(
    engineSource,
    /window\.addEventListener\("pocTestContentReady",\s*handlePOCTestContentReady\)/,
  );
  assert.match(engineSource, /window\.localStorage\.getItem\(POC_TEST_CONTENT_KEY\)/);
  assert.match(engineSource, /poc_content:\s*pocContent/);
});
