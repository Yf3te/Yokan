import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../');

const read = (relativePath) => fs.readFile(path.join(repoRoot, relativePath), 'utf8');

test('frontend debug logging is opt-in and cached', async () => {
  const source = await read('src/utils/frontendDebug.ts');

  assert.match(source, /DEBUG_STORAGE_KEY = ['"]yokan_debug_frontend['"]/);
  assert.match(source, /DEBUG_QUERY_PARAM = ['"]debug_frontend['"]/);
  assert.match(source, /NEXT_PUBLIC_FRONTEND_DEBUG === ['"]1['"]/);
  assert.match(source, /CACHE_MS = 1000/);
  assert.match(source, /if \(!isFrontendDebugEnabled\(\)\) return/);
});

test('hot frontend modules shadow console with the opt-in lightweight console', async () => {
  const hotFiles = [
    'src/utils/attackChainParser.ts',
    'src/utils/progressManager.ts',
    'src/utils/apiConfig.ts',
    'src/app/api/apiService.ts',
    'src/app/fingerprints/components/FingerprintEngine.tsx',
    'src/app/fingerprints/components/AutoPOCScanResults.tsx',
    'src/app/info-gathering/components/AttackChainResultsPage.tsx',
  ];

  for (const relativePath of hotFiles) {
    const source = await read(relativePath);
    assert.match(source, /frontendConsole/, `${relativePath} should import frontendConsole`);
    assert.match(source, /const console = frontendConsole;/, `${relativePath} should shadow noisy console output`);
  }
});

test('legacy debug logger no longer installs global console hooks unless debug is enabled', async () => {
  const source = await read('src/utils/debugLogger.ts');

  assert.match(source, /if \(!isFrontendDebugEnabled\(\)\) \{\s*return;\s*\}/);
  assert.match(source, /typeof window !== 'undefined' && isFrontendDebugEnabled\(\)/);
  assert.doesNotMatch(source, /console\.error = \(\.\.\.args\) => \{[\s\S]*originalConsoleError\.apply\(console, args\);[\s\S]*\};\s*}\s*}\s*\/\/ 自动初始化/s);
});
