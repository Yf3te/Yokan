export function normalizeToolsResponse(response) {
  const visited = new Set();
  const queue = [response];

  while (queue.length > 0) {
    const current = queue.shift();

    if (Array.isArray(current)) {
      return current;
    }

    if (!current || typeof current !== 'object') {
      continue;
    }

    if (visited.has(current)) {
      continue;
    }
    visited.add(current);

    if (Array.isArray(current.data)) {
      return current.data;
    }
    if (Array.isArray(current.items)) {
      return current.items;
    }
    if (Array.isArray(current.tools)) {
      return current.tools;
    }

    if (current.data) {
      queue.push(current.data);
    }
    if (current.items) {
      queue.push(current.items);
    }
    if (current.tools) {
      queue.push(current.tools);
    }
  }

  return [];
}
