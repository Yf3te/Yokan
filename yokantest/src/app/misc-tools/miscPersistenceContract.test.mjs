import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(currentDir, '..', '..');

function readSource(relativePath) {
  return readFileSync(path.join(projectRoot, relativePath), 'utf8');
}

test('stateful misc task pages persist task state separately from visible result rows', () => {
  const contracts = [
    {
      file: 'app/misc-tools/brute-force/page.tsx',
      taskKeys: [
        'yokan:brute-force:taskStatus',
        'yokan:brute-force:taskStats',
        'yokan:brute-force:resultCursor',
      ],
      resultKey: 'useToolState<BruteForceState>',
      largeResultStore: "storageKey: 'misc-tool-results:brute-force'",
    },
    {
      file: 'app/misc-tools/port-scan/page.tsx',
      taskKeys: [
        'yokan:port-scan:taskStatus',
        'yokan:port-scan:progress',
        'yokan:port-scan:resultCursor',
      ],
      resultKey: 'useToolState<PortScanState>',
      largeResultStore: "storageKey: 'misc-tool-results:port-scan'",
    },
    {
      file: 'app/misc-tools/app-collector/page.tsx',
      taskKeys: [
        'yokan:app-collector:taskStatus',
        'yokan:app-collector:progress',
        'yokan:app-collector:elapsed',
      ],
      resultKey: 'useToolState<AppCollectorState>',
      largeResultStore: "storageKey: 'misc-tool-results:app-collector'",
    },
  ];

  for (const contract of contracts) {
    const source = readSource(contract.file);
    assert.match(source, new RegExp(contract.resultKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), `${contract.file} must keep durable tool config state`);
    assert.match(source, /stripKeys:\s*\['results'\]/, `${contract.file} should strip large result arrays from compressed tool config state`);
    assert.match(source, /useBufferedResultPersistence/, `${contract.file} should persist large output through buffered result storage`);
    assert.match(source, new RegExp(contract.largeResultStore.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), `${contract.file} missing buffered result storage key`);
    assert.match(source, /driver:\s*'indexeddb'/, `${contract.file} should use IndexedDB for task/config persistence`);
    for (const key of contract.taskKeys) {
      assert.match(source, new RegExp(key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), `${contract.file} missing task persistence key ${key}`);
    }
  }
});

test('incremental misc tasks merge or page through full output instead of replacing with only the latest delta', () => {
  const bruteSource = readSource('app/misc-tools/brute-force/page.tsx');
  const portSource = readSource('app/misc-tools/port-scan/page.tsx');
  const githubSource = readSource('app/misc-tools/github-leak/page.tsx');

  assert.match(bruteSource, /resultPersistence\.appendChunk\(newResults,/);
  assert.match(bruteSource, /mergeBruteResults\(resultsRef\.current, newResults\)/);
  assert.match(bruteSource, /task\.total_results \?\?/);

  assert.match(portSource, /resultPersistence\.appendChunk\(newResults,/);
  assert.match(portSource, /mergePortResults\(resultsRef\.current, newResults\)/);
  assert.match(portSource, /setResultCursor\(lastSinceRef\.current\)/);
  assert.doesNotMatch(portSource, /JSON\.stringify\(merged\)\s*!==\s*JSON\.stringify\(existing\)/);

  assert.match(githubSource, /page_size:\s*pageSize/);
  assert.match(githubSource, /while \(allResults\.length < total && page <= 200\)/);
  assert.doesNotMatch(githubSource, /catch \(error\) \{[\s\S]{0,120}setResults\(\[\]\)/);
});

test('large misc result pages use buffered or terminal-only persistence', () => {
  const fileLeakSource = readSource('app/file-leak/page.tsx');
  const githubSource = readSource('app/misc-tools/github-leak/page.tsx');
  const singleTargetSource = readSource('app/misc-tools/single-target/page.tsx');
  const subdomainSource = readSource('app/misc-tools/subdomain-query/page.tsx');

  assert.match(fileLeakSource, /useBufferedResultPersistence<FileLeakResult>/);
  assert.match(fileLeakSource, /storageKey:\s*'misc-tool-results:file-leak'/);
  assert.match(fileLeakSource, /resultPersistence\.appendChunk\(added,/);
  assert.match(fileLeakSource, /resultPersistence\.saveFinal\(resultsRef\.current, tid\)/);
  assert.doesNotMatch(fileLeakSource, /usePersistentStateEx<FileLeakResult\[\]>/);

  assert.match(githubSource, /useBufferedResultPersistence<GitHubLeakResult>/);
  assert.match(githubSource, /storageKey:\s*'misc-tool-results:github-leak'/);
  assert.match(githubSource, /resultPersistence\.saveFinal\(nextResults, taskId\)/);
  assert.doesNotMatch(githubSource, /usePersistentStateEx<GitHubLeakResult\[\]>/);

  assert.match(singleTargetSource, /persistentSet\("misc-tool-result-single-target-breakthrough", nextResult, \{ compress: true \}\)/);
  assert.doesNotMatch(singleTargetSource, /usePersistentStateEx<BreakthroughResult \| null>/);

  assert.match(subdomainSource, /useBufferedResultPersistence<SubdomainPartial>/);
  assert.match(subdomainSource, /storageKey:\s*'misc-tool-results:subdomain-query'/);
  assert.match(subdomainSource, /partialPersistence\.appendChunk\(items, taskId \|\| getAsyncTaskId\('subdomain-query'\)\)/);
  assert.doesNotMatch(subdomainSource, /usePersistentStateEx<SubdomainResult \| null>/);
});

test('text-only misc utilities persist full editor output in IndexedDB', () => {
  const source = readSource('app/misc-tools/text-processing-workbench.tsx');
  for (const stateKey of ['text-compare', 'text-dedup', 'regex-extract']) {
    assert.match(source, new RegExp(`useToolState<[^>]+>\\('${stateKey}'[\\s\\S]+?driver:\\s*'indexeddb'[\\s\\S]+?compress:\\s*true`), `${stateKey} should persist full text output in compressed IndexedDB state`);
  }
});
