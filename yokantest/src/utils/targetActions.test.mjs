import test from 'node:test';
import assert from 'node:assert/strict';
import { createJiti } from 'jiti';

const jiti = createJiti(import.meta.url);
const { getTargetActionInfo } = jiti('./targetActions.ts');

test('getTargetActionInfo extracts URL visit target and domain', () => {
  const info = getTargetActionInfo('http://dzapp.ebfcn.net:8088/app/');

  assert.equal(info.url, 'http://dzapp.ebfcn.net:8088/app/');
  assert.equal(info.visitUrl, 'http://dzapp.ebfcn.net:8088/app/');
  assert.equal(info.domain, 'dzapp.ebfcn.net');
  assert.equal(info.copyLabel, 'URL');
});

test('getTargetActionInfo extracts IP from host:port assets', () => {
  const info = getTargetActionInfo('10.0.0.8:8080');

  assert.equal(info.visitUrl, 'http://10.0.0.8:8080/');
  assert.deepEqual(info.ips, ['10.0.0.8']);
  assert.equal(info.copyLabel, 'IP');
});

test('getTargetActionInfo ignores empty placeholder targets', () => {
  assert.equal(getTargetActionInfo('-'), null);
  assert.equal(getTargetActionInfo('   '), null);
});
