import test from 'node:test';
import assert from 'node:assert/strict';

import { summarizeSwaggerEndpoints } from './swaggerPageModel.js';

test('summarizeSwaggerEndpoints splits tested, pending, success, and error counts', () => {
  const endpoints = [
    { id: 1, tested: true, last_status: 200 },
    { id: 2, tested: true, last_status: 204 },
    { id: 3, tested: true, last_status: 404 },
    { id: 4, tested: false, last_status: 0 },
  ];
  const filtered = endpoints.slice(0, 3);

  assert.deepEqual(summarizeSwaggerEndpoints(endpoints, filtered), {
    total: 4,
    filtered: 3,
    tested: 3,
    pending: 1,
    success: 2,
    error: 1,
  });
});
