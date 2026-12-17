import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, 'TaskManagerContext.tsx');

test('task manager suppresses add/complete/fail toast notifications for silent background tasks', async () => {
  const source = await fs.readFile(sourcePath, 'utf8');

  assert.match(source, /const isSilentTask =/);
  assert.match(source, /metadata\?\.silent/);
  assert.match(source, /metadata\?\.suppressNotification/);
  assert.match(source, /if \(!isSilentTask\(newTask\)\) \{/);
  assert.match(source, /task && !isSilentTask\(task\)/);
});
