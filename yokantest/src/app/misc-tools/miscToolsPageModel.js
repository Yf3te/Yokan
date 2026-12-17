// @ts-check

const groupDefinitions = [
  {
    key: 'asset-recon',
    title: '采集与资产',
    itemKeys: new Set([
      'port-scan',
      'file-leak',
      'app-collector',
      'host-collision',
      'icp-query',
      'subdomain-query',
      'subsidiary-query',
    ]),
  },
  {
    key: 'interface-validation',
    title: '接口与验证',
    itemKeys: new Set([
      'swagger',
      'github-leak',
      'single-target',
      'brute-force',
    ]),
  },
  {
    key: 'text-utility',
    title: '文本与整理',
    itemKeys: new Set([
      'text-processing',
    ]),
  },
];

/**
 * @template {{ key: string }} T
 * @param {T[]} entries
 */
export function buildMiscToolGroups(entries) {
  const prepared = groupDefinitions.map((definition) => ({
    key: definition.key,
    title: definition.title,
    items: /** @type {T[]} */ ([]),
  }));
  const fallbackGroup = {
    key: 'other-tools',
    title: '其它工具',
    items: /** @type {T[]} */ ([]),
  };

  for (const entry of entries) {
    const matchedIndex = groupDefinitions.findIndex((definition) => definition.itemKeys.has(entry.key));
    if (matchedIndex >= 0) {
      prepared[matchedIndex].items.push(entry);
      continue;
    }
    fallbackGroup.items.push(entry);
  }

  return [...prepared.filter((group) => group.items.length > 0), ...(fallbackGroup.items.length > 0 ? [fallbackGroup] : [])];
}

/**
 * @param {{ items: unknown[] }[]} groups
 */
export function getMiscToolSummary(groups) {
  return {
    totalGroups: groups.length,
    totalTools: groups.reduce((sum, group) => sum + group.items.length, 0),
  };
}
