const isAttackChainDebugEnabled = () => {
  if (typeof window === 'undefined') return false;
  try {
    return window.localStorage.getItem('yokan_debug_frontend') === '1';
  } catch {
    return false;
  }
};

const frontendConsole = {
  log: (...args: unknown[]) => {
    if (isAttackChainDebugEnabled()) globalThis.console?.debug?.(...args);
  },
  warn: (...args: unknown[]) => {
    if (isAttackChainDebugEnabled()) globalThis.console?.warn?.(...args);
  },
  error: (...args: unknown[]) => {
    if (isAttackChainDebugEnabled()) globalThis.console?.error?.(...args);
  },
};

const console = frontendConsole;

// 攻击链解析器 - 支持多种数据格式
export interface AttackChainNode {
  id: string;
  name: string;
  type?: string;
  inputs: string[];  // 输入箭头来源节点ID列表
  outputs: string[]; // 输出箭头目标节点ID列表
  level?: number;    // 执行层级
  isParallel?: boolean;  // 是否为并行节点
  isSyncPoint?: boolean; // 是否为同步点（聚合点）
  waitFor?: string[];    // 需要等待的前置节点ID列表
}

export interface ParsedAttackChain {
  startNode: AttackChainNode;
  parallelGroups: AttackChainNode[][]; // 并行执行组
  syncPoints: AttackChainNode[];       // 同步点列表
  executionFlow: AttackChainNode[];    // 完整执行流程
  maxLevel: number;                    // 最大执行层级
}

/**
 * 解析攻击链结构 - 支持多种数据格式
 */
export function parseAttackChainStructure(chain: any): ParsedAttackChain {
  console.log('🔍 解析攻击链结构:', chain);
  
  if (!chain) {
    console.log('❌ 攻击链为空');
    return createEmptyResult();
  }

  // 支持多种数据格式
  let rawNodes: any[] = [];
  
  if (chain.tool_nodes) {
    if (Array.isArray(chain.tool_nodes)) {
      rawNodes = chain.tool_nodes;
      console.log('✅ 使用tool_nodes数组格式');
    } else if (typeof chain.tool_nodes === 'string') {
      try {
        rawNodes = JSON.parse(chain.tool_nodes);
        console.log('✅ 使用tool_nodes字符串格式，解析成功');
      } catch (e) {
        console.log('❌ tool_nodes JSON解析失败:', e);
        return createEmptyResult();
      }
    }
  } else if (chain.ToolNodes && Array.isArray(chain.ToolNodes)) {
    rawNodes = chain.ToolNodes;
    console.log('✅ 使用ToolNodes格式');
  } else if (chain.modules && Array.isArray(chain.modules)) {
    rawNodes = chain.modules;
    console.log('✅ 使用modules格式');
  } else {
    console.log('❌ 未找到有效的节点数据');
    console.log('chain结构:', Object.keys(chain));
    return createEmptyResult();
  }

  console.log('📊 原始节点数据:', rawNodes);

  if (rawNodes.length === 0) {
    console.log('❌ 节点数组为空');
    return createEmptyResult();
  }

  // 1. 构建节点映射
  const nodeMap = new Map<string, AttackChainNode>();
  const nodes: AttackChainNode[] = [];

  // 初始化所有节点
  rawNodes.forEach((node: any) => {
    const attackNode: AttackChainNode = {
      id: node.id,
      name: node.name || node.Name || node.tool_name || '未知工具',
      type: node.type || node.Type,
      inputs: [],
      outputs: [],
      level: 0,
      isParallel: false,
      isSyncPoint: false,
      waitFor: []
    };
    
    nodeMap.set(node.id, attackNode);
    nodes.push(attackNode);
  });

  // 2. 分析连接关系 - 支持多种格式
  if (chain.tool_edges && Array.isArray(chain.tool_edges)) {
    // 传统的edges格式
    console.log('🔗 使用tool_edges连接关系');
    chain.tool_edges.forEach((edge: any) => {
      const sourceNode = nodeMap.get(edge.source);
      const targetNode = nodeMap.get(edge.target);
      
      if (sourceNode && targetNode) {
        sourceNode.outputs.push(edge.target);
        targetNode.inputs.push(edge.source);
      }
    });
  } else {
    // 基于children和parent_id的连接关系
    console.log('🔗 使用children/parent_id连接关系');
    rawNodes.forEach((node: any) => {
      const currentNode = nodeMap.get(node.id);
      if (!currentNode) return;
      
      // 处理children关系
      if (node.children && Array.isArray(node.children)) {
        node.children.forEach((childId: string) => {
          const childNode = nodeMap.get(childId);
          if (childNode && !currentNode.outputs.includes(childId)) {
            currentNode.outputs.push(childId);
            if (!childNode.inputs.includes(node.id)) {
              childNode.inputs.push(node.id);
            }
          }
        });
      }
      
      // 处理parent_id关系
      if (node.parent_id || node.parentId) {
        const parentId = node.parent_id || node.parentId;
        const parentNode = nodeMap.get(parentId);
        if (parentNode && !parentNode.outputs.includes(node.id)) {
          parentNode.outputs.push(node.id);
          if (!currentNode.inputs.includes(parentId)) {
            currentNode.inputs.push(parentId);
          }
        }
      }
    });
  }

  console.log('🔗 连接关系建立完成');
  nodes.forEach(node => {
    console.log(`节点 ${node.name}: 输入[${node.inputs.join(',')}] -> 输出[${node.outputs.join(',')}]`);
  });

  // 🔧 数据修复：处理保存时丢失的连接关系
  repairMissingConnections(nodes, nodeMap);

  // 3. 识别起始节点（没有输入的节点）
  const startNodes = nodes.filter(node => node.inputs.length === 0);
  console.log('🚀 起始节点:', startNodes.map(n => n.name));
  
  if (startNodes.length === 0) {
    console.warn('⚠️ 未找到起始节点，使用第一个节点');
    return createSimpleChain(nodes);
  }

  // 4. 重新分析并行和同步逻辑
  nodes.forEach(node => {
    // 多个输出 = 分支节点（产生并行）
    if (node.outputs.length > 1) {
      node.isParallel = true;
      console.log(`🔀 分支节点: ${node.name} -> ${node.outputs.length}个分支`);
    }
    
    // 多个输入 = 汇聚点（需要同步）
    // 但要区分：渐进式汇聚 vs 严格同步
    if (node.inputs.length > 1) {
      // 检查是否所有输入都来自同一层级的并行节点
      const inputNodes = node.inputs.map(id => nodeMap.get(id)).filter(Boolean);
      const inputLevels = inputNodes.map(n => n?.level || 0);
      const uniqueLevels = [...new Set(inputLevels)];
      
      if (uniqueLevels.length === 1) {
        // 所有输入来自同一层级 = 严格同步点
        node.isSyncPoint = true;
        node.waitFor = [...node.inputs];
        console.log(`🔗 严格同步点: ${node.name} <- 等待${node.inputs.length}个同级节点`);
      } else {
        // 输入来自不同层级 = 渐进式汇聚（可以提前开始）
        console.log(`📥 渐进式汇聚: ${node.name} <- 接收来自不同层级的输入`);
      }
    }
  });

  // 5. 计算执行层级 - 使用简化的层级分配
  calculateLevelsCorrect(nodes, nodeMap);

  // 6. 按层级分组
  const maxLevel = Math.max(...nodes.map(n => n.level || 0));
  const parallelGroups: AttackChainNode[][] = [];
  
  for (let level = 0; level <= maxLevel; level++) {
    const levelNodes = nodes.filter(n => n.level === level);
    if (levelNodes.length > 0) {
      parallelGroups.push(levelNodes);
    }
  }

  // 7. 识别同步点
  const syncPoints = nodes.filter(n => n.isSyncPoint);
  const executionFlow = parallelGroups.flat();

  console.log('✅ 解析完成');
  console.log('📈 执行层级:', maxLevel + 1);
  console.log('🔄 并行组:', parallelGroups.map(g => g.map(n => n.name)));
  console.log('🔄 同步点:', syncPoints.map(n => n.name));

  return {
    startNode: startNodes[0],
    parallelGroups,
    syncPoints,
    executionFlow,
    maxLevel
  };
}

// 辅助函数：创建空结果
function createEmptyResult(): ParsedAttackChain {
  return {
    startNode: {} as AttackChainNode,
    parallelGroups: [],
    syncPoints: [],
    executionFlow: [],
    maxLevel: 0
  };
}

// 辅助函数：创建简单链（当无法解析连接关系时）
function createSimpleChain(nodes: AttackChainNode[]): ParsedAttackChain {
  if (nodes.length === 0) return createEmptyResult();
  
  const parallelGroups = nodes.map((node, index) => {
    node.level = index;
    return [node];
  });
  
  return {
    startNode: nodes[0],
    parallelGroups,
    syncPoints: [],
    executionFlow: nodes,
    maxLevel: nodes.length - 1
  };
}

// 辅助函数：使用改进的拓扑排序计算执行层级
function calculateLevelsWithTopologicalSort(nodes: AttackChainNode[], nodeMap: Map<string, AttackChainNode>) {
  // 初始化所有节点的层级为0
  nodes.forEach(node => {
    node.level = 0;
  });
  
  // 找到所有起始节点（没有输入的节点）
  const startNodes = nodes.filter(node => node.inputs.length === 0);
  console.log('🚀 拓扑排序 - 起始节点:', startNodes.map(n => n.name));
  
  // 改进的算法：允许节点在有部分输入时就开始执行
  const processed = new Set<string>();
  const queue = [...startNodes];
  
  while (queue.length > 0) {
    const currentNode = queue.shift()!;
    if (processed.has(currentNode.id)) continue;
    
    console.log(`📍 处理节点: ${currentNode.name} (层级: ${currentNode.level})`);
    processed.add(currentNode.id);
    
    // 处理所有输出节点
    currentNode.outputs.forEach(outputId => {
      const childNode = nodeMap.get(outputId);
      if (!childNode) return;
      
      // 对于有多个输入的节点（汇聚点），使用特殊处理
      if (childNode.inputs.length > 1) {
        // 汇聚点的层级是所有输入中最小的层级+1（可以提前开始）
        let minInputLevel = Infinity;
        let hasProcessedInput = false;
        
        childNode.inputs.forEach(inputId => {
          const parentNode = nodeMap.get(inputId);
          if (parentNode && processed.has(parentNode.id)) {
            minInputLevel = Math.min(minInputLevel, parentNode.level || 0);
            hasProcessedInput = true;
          }
        });
        
        // 如果有至少一个输入已处理，汇聚点可以在下一层级开始
        if (hasProcessedInput && minInputLevel !== Infinity) {
          childNode.level = Math.max(childNode.level || 0, minInputLevel + 1);
          
          if (!processed.has(childNode.id)) {
            queue.push(childNode);
            console.log(`➕ 汇聚点提前启动: ${childNode.name} (层级: ${childNode.level})`);
          }
        }
      } else {
        // 单输入节点的正常处理
        childNode.level = Math.max(childNode.level || 0, (currentNode.level || 0) + 1);
        
        if (!processed.has(childNode.id)) {
          queue.push(childNode);
          console.log(`➕ 添加到队列: ${childNode.name} (层级: ${childNode.level})`);
        }
      }
    });
  }
  
  console.log('📊 最终层级分配:');
  nodes.forEach(node => {
    console.log(`  ${node.name}: 层级 ${node.level}, 输入[${node.inputs.join(',')}], 输出[${node.outputs.join(',')}]`);
  });
}

// 其他辅助函数
export function getNodeExecutionStatus(nodeId: string): 'pending' | 'running' | 'completed' | 'error' {
  return 'pending';
}

export function getNodeDataCount(nodeId: string): number {
  return 0;
}

export function canNodeStart(node: AttackChainNode, completedNodes: Set<string>): boolean {
  return node.inputs.every(inputId => completedNodes.has(inputId));
}

export function getNextExecutableNodes(parsedChain: ParsedAttackChain, completedNodes: Set<string>): AttackChainNode[] {
  return parsedChain.executionFlow.filter(node => 
    !completedNodes.has(node.id) && canNodeStart(node, completedNodes)
  );
} 



// 简化的层级计算算法
function calculateLevelsSimple(nodes: AttackChainNode[], nodeMap: Map<string, AttackChainNode>) {
  // 找到起始节点
  const startNodes = nodes.filter(node => node.inputs.length === 0);
  console.log('🚀 简化算法 - 起始节点:', startNodes.map(n => n.name));
  
  // 起始节点设为层级0
  startNodes.forEach(node => {
    node.level = 0;
  });
  
  // 第1层：起始节点的直接输出，但要考虑依赖关系
  const level1Nodes: AttackChainNode[] = [];
  startNodes.forEach(startNode => {
    startNode.outputs.forEach(outputId => {
      const outputNode = nodeMap.get(outputId);
      if (outputNode) {
        // 检查这个节点是否只依赖起始节点
        const onlyDependsOnStart = outputNode.inputs.every(inputId => 
          startNodes.some(start => start.id === inputId)
        );
        
        if (onlyDependsOnStart) {
          outputNode.level = 1;
          level1Nodes.push(outputNode);
          console.log(`📍 第1层节点: ${outputNode.name} (只依赖起始节点)`);
        } else {
          console.log(`⏳ 延后处理: ${outputNode.name} (有其他依赖)`);
        }
      }
    });
  });
  
  // 后续层级：基于最短路径
  let currentLevel = 1;
  let processedNodes = new Set([...startNodes.map(n => n.id), ...level1Nodes.map(n => n.id)]);
  
  while (processedNodes.size < nodes.length) {
    const nextLevelNodes: AttackChainNode[] = [];
    
    // 查找下一层的候选节点
    nodes.forEach(node => {
      if (!processedNodes.has(node.id)) {
        // 检查是否有至少一个输入已被处理
        const hasProcessedInput = node.inputs.some(inputId => processedNodes.has(inputId));
        if (hasProcessedInput) {
          node.level = currentLevel + 1;
          nextLevelNodes.push(node);
          console.log(`📍 第${currentLevel + 1}层节点: ${node.name}`);
        }
      }
    });
    
    if (nextLevelNodes.length === 0) break; // 防止无限循环
    
    nextLevelNodes.forEach(node => processedNodes.add(node.id));
    currentLevel++;
  }
  
  console.log('📊 简化算法 - 最终层级分配:');
  nodes.forEach(node => {
    console.log(`  ${node.name}: 层级 ${node.level}, 输入[${node.inputs.join(',')}], 输出[${node.outputs.join(',')}]`);
  });
}

// 正确的拓扑排序层级计算算法
function calculateLevelsCorrect(nodes: AttackChainNode[], nodeMap: Map<string, AttackChainNode>) {
  console.log('🚀 正确算法 - 开始拓扑排序');
  
  // 初始化所有节点层级为-1（未处理）
  nodes.forEach(node => {
    node.level = -1;
  });
  
  // 找到起始节点并设为层级0
  const startNodes = nodes.filter(node => node.inputs.length === 0);
  startNodes.forEach(node => {
    node.level = 0;
    console.log(`📍 起始节点: ${node.name} (层级: 0)`);
  });
  
  // 迭代处理每一层
  let hasChanges = true;
  
  while (hasChanges) {
    hasChanges = false;
    
    nodes.forEach(node => {
      if (node.level === -1) { // 未处理的节点
        // 检查所有输入节点是否都已分配层级
        let maxInputLevel = -1;
        let allInputsProcessed = true;
        
        for (const inputId of node.inputs) {
          const inputNode = nodeMap.get(inputId);
          if (!inputNode || inputNode.level === -1) {
            allInputsProcessed = false;
            break;
          }
          maxInputLevel = Math.max(maxInputLevel, inputNode.level ?? 0);
        }
        
        // 如果所有输入都已处理，分配层级
        if (allInputsProcessed) {
          node.level = maxInputLevel + 1;
          hasChanges = true;
          console.log(`📍 分配层级: ${node.name} (层级: ${node.level}) - 等待所有前置节点完成`);
        }
      }
    });
  }
  
  console.log('📊 正确算法 - 最终层级分配:');
  nodes.forEach(node => {
    console.log(`  ${node.name}: 层级 ${node.level}, 输入[${node.inputs.join(',')}], 输出[${node.outputs.join(',')}]`);
  });
}

/**
 * 修复保存时丢失的连接关系
 * 基于常见的攻击链模式和节点名称进行智能修复
 */
function repairMissingConnections(nodes: AttackChainNode[], nodeMap: Map<string, AttackChainNode>) {
  console.log('🔧 开始修复缺失的连接关系...');
  
  // 查找特定的节点
  const portScanNode = nodes.find(n => n.name.includes('端口扫描'));
  const urlConstructorNode = nodes.find(n => n.name.includes('URL资产构造') || n.name.includes('URL构造'));
  const subdomainNode = nodes.find(n => n.name.includes('子域名收集'));
  
  if (portScanNode && urlConstructorNode) {
    // 修复：端口扫描 → URL资产构造器
    if (!portScanNode.outputs.includes(urlConstructorNode.id)) {
      console.log(`🔧 修复连接: ${portScanNode.name} → ${urlConstructorNode.name}`);
      portScanNode.outputs.push(urlConstructorNode.id);
      
      if (!urlConstructorNode.inputs.includes(portScanNode.id)) {
        urlConstructorNode.inputs.push(portScanNode.id);
      }
    }
  }
  
  // 修复其他常见的缺失连接
  if (subdomainNode && urlConstructorNode) {
    // 确保子域名收集 → URL资产构造器的连接存在
    if (!subdomainNode.outputs.includes(urlConstructorNode.id)) {
      console.log(`🔧 修复连接: ${subdomainNode.name} → ${urlConstructorNode.name}`);
      subdomainNode.outputs.push(urlConstructorNode.id);
      
      if (!urlConstructorNode.inputs.includes(subdomainNode.id)) {
        urlConstructorNode.inputs.push(subdomainNode.id);
      }
    }
  }
  
  console.log('🔧 连接修复完成');
  nodes.forEach(node => {
    console.log(`修复后 ${node.name}: 输入[${node.inputs.join(',')}] -> 输出[${node.outputs.join(',')}]`);
  });
}
