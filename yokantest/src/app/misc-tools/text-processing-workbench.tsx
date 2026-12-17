'use client';

import React from 'react';
import { App, Button, Input, Modal, Select, Space, Switch, Typography } from 'antd';
import { useToolState } from '@/hooks/usePersistentState';
import { MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import { copyTextToClipboard } from '@/utils/clipboard';

const { TextArea } = Input;
const { Text } = Typography;
const { Option } = Select;

export type TextProcessingMode = 'compare' | 'dedup' | 'regex';

type DiffSegment = {
  type: 'equal' | 'added' | 'removed';
  text: string;
};

type DiffLine = {
  type: 'equal' | 'added' | 'removed' | 'modified';
  lineNum?: number;
  segments: DiffSegment[];
  rawContent: string;
};

interface TextCompareState {
  originalText: string;
  newText: string;
  resultText: string;
  separator: string;
  customSep: string;
  showVisualDiff: boolean;
}

interface TextDedupState {
  inputText: string;
  outputText: string;
  originalSeparator: string;
  targetSeparator: string;
  customOriginalSep: string;
  customTargetSep: string;
  stats: { original: number; deduplicated: number; removed: number };
}

interface RegexExtractState {
  inputText: string;
  pattern: string;
  flags: string;
  outputText: string;
  deduplicate: boolean;
  stats: { total: number; unique: number };
}

const compareDefaultState: TextCompareState = {
  originalText: '',
  newText: '',
  resultText: '',
  separator: '换行[\\n]',
  customSep: '',
  showVisualDiff: false,
};

const dedupDefaultState: TextDedupState = {
  inputText: '',
  outputText: '',
  originalSeparator: '换行[\\n]',
  targetSeparator: '换行[\\n]',
  customOriginalSep: '',
  customTargetSep: '',
  stats: { original: 0, deduplicated: 0, removed: 0 },
};

const regexDefaultState: RegexExtractState = {
  inputText: '',
  pattern: '',
  flags: 'gi',
  outputText: '',
  deduplicate: true,
  stats: { total: 0, unique: 0 },
};

const separatorMap: Record<string, string> = {
  '换行[\\n]': '\n',
  '逗号[,]': ',',
  '分号[;]': ';',
  '空格[ ]': ' ',
  '制表符[\\t]': '\t',
  '竖线[|]': '|',
  自定义: 'CUSTOM',
};

const textProcessingModes: Array<{ key: TextProcessingMode; label: string; hint: string }> = [
  { key: 'compare', label: '对比', hint: '新增/差异/拼接' },
  { key: 'dedup', label: '去重', hint: '去重/分隔符转换' },
  { key: 'regex', label: '正则', hint: '提取/预设/去重' },
];

const presetPatterns = [
  { label: 'IP地址', value: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b', desc: '匹配IPv4地址' },
  { label: '域名', value: '(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}', desc: '匹配域名' },
  { label: 'URL', value: 'https?://[^\\s<>"{}|\\\\^`\\[\\]]+', desc: '匹配HTTP/HTTPS链接' },
  { label: '邮箱', value: '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}', desc: '匹配邮箱地址' },
  { label: '手机号', value: '1[3-9]\\d{9}', desc: '匹配中国手机号' },
  { label: '身份证', value: '\\d{17}[\\dXx]', desc: '匹配18位身份证号' },
  { label: 'MD5', value: '\\b[a-fA-F0-9]{32}\\b', desc: '匹配MD5哈希值' },
  { label: 'JWT Token', value: 'eyJ[a-zA-Z0-9_-]*\\.eyJ[a-zA-Z0-9_-]*\\.[a-zA-Z0-9_-]*', desc: '匹配JWT Token' },
  { label: 'API Key', value: '(?:api[_-]?key|apikey|api_secret)[\\s:=]+[\'\"]?([a-zA-Z0-9_-]{16,})[\'\"]?', desc: '匹配API密钥' },
  { label: 'AWS Key', value: 'AKIA[0-9A-Z]{16}', desc: '匹配AWS Access Key' },
  { label: '私钥', value: '-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----', desc: '匹配私钥头部' },
  { label: '端口', value: ':\\d{1,5}\\b', desc: '匹配端口号' },
  { label: 'MAC地址', value: '(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', desc: '匹配MAC地址' },
  { label: 'Base64', value: '(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?', desc: '匹配Base64编码' },
];

function actualSeparator(selected: string, customValue: string) {
  if (selected === '自定义') return customValue || '\n';
  return separatorMap[selected] || '\n';
}

function separatorDisplay(selected: string, customValue: string) {
  if (selected === '自定义' && customValue) return `自定义[${customValue}]`;
  return selected;
}

function splitItems(text: string, sep: string) {
  return text.split(sep).map((item) => item.trim()).filter(Boolean);
}

function renderDiffLine(line: DiffLine, index: number) {
  const bgColor =
    line.type === 'added'
      ? 'rgba(46, 160, 67, 0.15)'
      : line.type === 'removed'
        ? 'rgba(248, 81, 73, 0.15)'
        : line.type === 'modified'
          ? 'rgba(210, 153, 34, 0.1)'
          : 'transparent';
  const prefix = line.type === 'added' ? '+' : line.type === 'removed' ? '-' : line.type === 'modified' ? '~' : ' ';
  const prefixColor =
    line.type === 'added'
      ? '#2f8f46'
      : line.type === 'removed'
        ? '#cf3d3d'
        : line.type === 'modified'
          ? '#a16a00'
          : 'var(--text-muted)';

  return (
    <div
      key={index}
      style={{
        background: bgColor,
        padding: '2px 8px',
        fontFamily: 'monospace',
        fontSize: 12,
        minHeight: 22,
        display: 'flex',
        alignItems: 'flex-start',
        borderBottom: '1px solid var(--border-color, rgba(128,128,128,0.2))',
      }}
    >
      <span style={{ width: 30, color: 'var(--text-muted)', fontSize: 10, flexShrink: 0, paddingTop: 2 }}>
        {line.lineNum || ''}
      </span>
      <span style={{ width: 16, color: prefixColor, fontWeight: 700, flexShrink: 0, paddingTop: 2 }}>{prefix}</span>
      <span style={{ wordBreak: 'break-all', flex: 1 }}>
        {line.segments.map((seg, idx) => {
          let segStyle: React.CSSProperties = {};
          if (seg.type === 'added') {
            segStyle = { background: 'rgba(46, 160, 67, 0.32)', color: '#1f7a35', borderRadius: 2, padding: '0 1px' };
          } else if (seg.type === 'removed') {
            segStyle = { background: 'rgba(248, 81, 73, 0.32)', color: '#b4232a', borderRadius: 2, padding: '0 1px', textDecoration: 'line-through' };
          }
          return <span key={idx} style={segStyle}>{seg.text}</span>;
        })}
      </span>
    </div>
  );
}

interface TextProcessingWorkbenchProps {
  initialMode?: TextProcessingMode;
}

export function TextProcessingWorkbench({ initialMode = 'compare' }: TextProcessingWorkbenchProps) {
  const { message } = App.useApp();
  const [activeMode, setActiveMode] = React.useState<TextProcessingMode>(initialMode);
  const [customModal, setCustomModal] = React.useState<null | 'compare' | 'dedupOriginal' | 'dedupTarget'>(null);
  const [tempCustomSep, setTempCustomSep] = React.useState('');
  const [showPresets, setShowPresets] = React.useState(false);
  const [diffResult, setDiffResult] = React.useState<{ left: DiffLine[]; right: DiffLine[] }>({ left: [], right: [] });

  const compare = useToolState<TextCompareState>('text-compare', compareDefaultState, {
    driver: 'indexeddb',
    debounceMs: 500,
    compress: true,
  });
  const dedup = useToolState<TextDedupState>('text-dedup', dedupDefaultState, {
    driver: 'indexeddb',
    debounceMs: 500,
    compress: true,
  });
  const regexState = useToolState<RegexExtractState>('regex-extract', regexDefaultState, {
    driver: 'indexeddb',
    debounceMs: 500,
    compress: true,
  });

  const compareSep = actualSeparator(compare.state.separator, compare.state.customSep);
  const originalCount = splitItems(compare.state.originalText, compareSep).length;
  const newCount = splitItems(compare.state.newText, compareSep).length;
  const resultCount = compare.state.resultText ? splitItems(compare.state.resultText, compareSep).length : 0;

  const setCustomSeparator = (scope: NonNullable<typeof customModal>, value: string) => {
    if (!value) {
      message.warning('请输入自定义分隔符');
      return;
    }
    if (scope === 'compare') compare.updateFields({ customSep: value, separator: '自定义' });
    if (scope === 'dedupOriginal') dedup.updateFields({ customOriginalSep: value, originalSeparator: '自定义' });
    if (scope === 'dedupTarget') dedup.updateFields({ customTargetSep: value, targetSeparator: '自定义' });
    setCustomModal(null);
  };

  const openCustomSeparator = (scope: NonNullable<typeof customModal>) => {
    setCustomModal(scope);
    if (scope === 'compare') setTempCustomSep(compare.state.customSep);
    if (scope === 'dedupOriginal') setTempCustomSep(dedup.state.customOriginalSep);
    if (scope === 'dedupTarget') setTempCustomSep(dedup.state.customTargetSep);
  };

  const handleCompareSeparatorChange = (value: string) => {
    if (value === '自定义') openCustomSeparator('compare');
    else compare.updateField('separator', value);
  };

  const handleOriginalSeparatorChange = (value: string) => {
    if (value === '自定义') openCustomSeparator('dedupOriginal');
    else dedup.updateField('originalSeparator', value);
  };

  const handleTargetSeparatorChange = (value: string) => {
    if (value === '自定义') openCustomSeparator('dedupTarget');
    else dedup.updateField('targetSeparator', value);
  };

  const copyOutput = async (value: string) => {
    if (!value) {
      message.warning('没有可复制的内容');
      return;
    }
    const ok = await copyTextToClipboard(value);
    ok ? message.success('已复制') : message.error('复制失败');
  };

  const handleFindNew = () => {
    const originalSet = new Set(splitItems(compare.state.originalText, compareSep));
    const newOnly = splitItems(compare.state.newText, compareSep).filter((item) => !originalSet.has(item));
    const uniqueNew = [...new Set(newOnly)];
    compare.updateField('resultText', uniqueNew.join(compareSep));
    message.success(`找到 ${uniqueNew.length} 条新增数据`);
  };

  const handleConcatOneToMany = () => {
    const leftLines = splitItems(compare.state.originalText, compareSep);
    const rightLines = splitItems(compare.state.newText, compareSep);
    if (!leftLines.length) {
      message.warning('请先输入左侧文本');
      return;
    }
    if (!rightLines.length) {
      message.warning('请先输入右侧文本');
      return;
    }
    const result: string[] = [];
    for (const left of leftLines) {
      for (const right of rightLines) result.push(`${left}${right}`);
    }
    compare.updateField('resultText', result.join(compareSep));
    message.success(`已完成多行对多行拼接，共 ${result.length} 条组合`);
  };

  const computeCharDiff = (oldStr: string, newStr: string): { oldSegments: DiffSegment[]; newSegments: DiffSegment[] } => {
    const oldChars = oldStr.split('');
    const newChars = newStr.split('');
    const m = oldChars.length;
    const n = newChars.length;
    const dp: number[][] = Array(m + 1).fill(null).map(() => Array(n + 1).fill(0));
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        dp[i][j] = oldChars[i - 1] === newChars[j - 1] ? dp[i - 1][j - 1] + 1 : Math.max(dp[i - 1][j], dp[i][j - 1]);
      }
    }
    const oldSegments: DiffSegment[] = [];
    const newSegments: DiffSegment[] = [];
    let i = m;
    let j = n;
    let oldTemp = '';
    let newTemp = '';
    let equalTemp = '';

    while (i > 0 || j > 0) {
      if (i > 0 && j > 0 && oldChars[i - 1] === newChars[j - 1]) {
        if (oldTemp) { oldSegments.unshift({ type: 'removed', text: oldTemp }); oldTemp = ''; }
        if (newTemp) { newSegments.unshift({ type: 'added', text: newTemp }); newTemp = ''; }
        equalTemp = oldChars[i - 1] + equalTemp;
        i--; j--;
      } else if (j > 0 && (i === 0 || dp[i][j - 1] >= dp[i - 1][j])) {
        if (equalTemp) { oldSegments.unshift({ type: 'equal', text: equalTemp }); newSegments.unshift({ type: 'equal', text: equalTemp }); equalTemp = ''; }
        newTemp = newChars[j - 1] + newTemp;
        j--;
      } else if (i > 0) {
        if (equalTemp) { oldSegments.unshift({ type: 'equal', text: equalTemp }); newSegments.unshift({ type: 'equal', text: equalTemp }); equalTemp = ''; }
        oldTemp = oldChars[i - 1] + oldTemp;
        i--;
      }
    }
    if (equalTemp) { oldSegments.unshift({ type: 'equal', text: equalTemp }); newSegments.unshift({ type: 'equal', text: equalTemp }); }
    if (oldTemp) oldSegments.unshift({ type: 'removed', text: oldTemp });
    if (newTemp) newSegments.unshift({ type: 'added', text: newTemp });
    return { oldSegments, newSegments };
  };

  const computeVisualDiff = () => {
    const originalLines = compare.state.originalText.split(compareSep);
    const newLines = compare.state.newText.split(compareSep);
    const leftDiff: DiffLine[] = [];
    const rightDiff: DiffLine[] = [];
    const maxLen = Math.max(originalLines.length, newLines.length);

    for (let i = 0; i < maxLen; i++) {
      const oldLine = i < originalLines.length ? originalLines[i] : null;
      const newLine = i < newLines.length ? newLines[i] : null;
      if (oldLine === null && newLine !== null) {
        leftDiff.push({ type: 'equal', segments: [], rawContent: '' });
        rightDiff.push({ type: 'added', lineNum: i + 1, segments: [{ type: 'added', text: newLine }], rawContent: newLine });
      } else if (oldLine !== null && newLine === null) {
        leftDiff.push({ type: 'removed', lineNum: i + 1, segments: [{ type: 'removed', text: oldLine }], rawContent: oldLine });
        rightDiff.push({ type: 'equal', segments: [], rawContent: '' });
      } else if (oldLine === newLine) {
        leftDiff.push({ type: 'equal', lineNum: i + 1, segments: [{ type: 'equal', text: oldLine || '' }], rawContent: oldLine || '' });
        rightDiff.push({ type: 'equal', lineNum: i + 1, segments: [{ type: 'equal', text: newLine || '' }], rawContent: newLine || '' });
      } else {
        const { oldSegments, newSegments } = computeCharDiff(oldLine || '', newLine || '');
        leftDiff.push({ type: 'modified', lineNum: i + 1, segments: oldSegments, rawContent: oldLine || '' });
        rightDiff.push({ type: 'modified', lineNum: i + 1, segments: newSegments, rawContent: newLine || '' });
      }
    }
    setDiffResult({ left: leftDiff, right: rightDiff });
    compare.updateField('showVisualDiff', true);
    message.success(`差异对比完成：新增 ${rightDiff.filter((d) => d.type === 'added').length} 行，删除 ${leftDiff.filter((d) => d.type === 'removed').length} 行，修改 ${leftDiff.filter((d) => d.type === 'modified').length} 行`);
  };

  const handleDeduplicate = () => {
    if (!dedup.state.inputText.trim()) {
      message.warning('请输入要处理的文本');
      return;
    }
    const sourceSep = actualSeparator(dedup.state.originalSeparator, dedup.state.customOriginalSep);
    const targetSep = actualSeparator(dedup.state.targetSeparator, dedup.state.customTargetSep);
    const lines = splitItems(dedup.state.inputText, sourceSep);
    const uniqueLines = [...new Set(lines)];
    dedup.updateFields({
      outputText: uniqueLines.join(targetSep),
      stats: { original: lines.length, deduplicated: uniqueLines.length, removed: lines.length - uniqueLines.length },
    });
    message.success(`去重完成，删除 ${lines.length - uniqueLines.length} 条`);
  };

  const handleChangeSeparator = () => {
    if (!dedup.state.inputText.trim()) {
      message.warning('请输入要处理的文本');
      return;
    }
    const sourceSep = actualSeparator(dedup.state.originalSeparator, dedup.state.customOriginalSep);
    const targetSep = actualSeparator(dedup.state.targetSeparator, dedup.state.customTargetSep);
    const lines = splitItems(dedup.state.inputText, sourceSep);
    dedup.updateFields({
      outputText: lines.join(targetSep),
      stats: { original: lines.length, deduplicated: lines.length, removed: 0 },
    });
    message.success('分隔符转换完成');
  };

  const handleExtract = () => {
    if (!regexState.state.inputText.trim()) {
      message.warning('请输入要处理的文本');
      return;
    }
    if (!regexState.state.pattern.trim()) {
      message.warning('请输入正则表达式');
      return;
    }
    try {
      const regex = new RegExp(regexState.state.pattern, regexState.state.flags);
      const matches: string[] = [];
      let match;
      if (regexState.state.flags.includes('g')) {
        while ((match = regex.exec(regexState.state.inputText)) !== null) {
          matches.push(match[0]);
          if (match.index === regex.lastIndex) regex.lastIndex++;
        }
      } else {
        match = regex.exec(regexState.state.inputText);
        if (match) matches.push(match[0]);
      }
      const outputMatches = regexState.state.deduplicate ? [...new Set(matches)] : matches;
      regexState.updateFields({
        outputText: outputMatches.join('\n'),
        stats: { total: matches.length, unique: new Set(matches).size },
      });
      message.success(`提取完成，共匹配 ${matches.length} 项`);
    } catch (error) {
      message.error(`正则表达式错误: ${(error as Error).message}`);
    }
  };

  const handleSelectPreset = (value: string) => {
    const preset = presetPatterns.find((item) => item.value === value);
    if (!preset) return;
    regexState.updateField('pattern', preset.value);
    message.success(`已选择: ${preset.label}`);
    setShowPresets(false);
  };

  const renderModeTabs = () => (
    <div className="text-processing-mode-tabs" role="tablist" aria-label="文本处理模式">
      {textProcessingModes.map((mode) => (
        <button
          key={mode.key}
          type="button"
          role="tab"
          aria-selected={activeMode === mode.key}
          className={activeMode === mode.key ? 'text-processing-mode-tab active' : 'text-processing-mode-tab'}
          onClick={() => setActiveMode(mode.key)}
        >
          <span>{mode.label}</span>
          <em>{mode.hint}</em>
        </button>
      ))}
    </div>
  );

  const renderCompareControls = () => (
    <div className="tool-inline-actions tool-inline-actions-wrap text-processing-actions">
      <Select value={compare.state.separator} onChange={handleCompareSeparatorChange} className="misc-plain-select" style={{ width: 128 }} size="small">
        {Object.keys(separatorMap).map((key) => <Option key={key} value={key}>{key}</Option>)}
      </Select>
      <Button size="small" onClick={() => compare.updateFields({ originalText: compare.state.newText, newText: compare.state.originalText })} className="misc-action-button misc-fileleak-button">交换左右</Button>
      <Button size="small" onClick={handleFindNew} className="misc-action-button misc-action-button-primary misc-fileleak-button">查找新增</Button>
      <Button size="small" onClick={handleConcatOneToMany} className="misc-action-button misc-fileleak-button">一对多拼接</Button>
      <Button size="small" onClick={computeVisualDiff} className="misc-action-button misc-fileleak-button">生成可视化</Button>
      <Button size="small" onClick={() => compare.updateField('showVisualDiff', !compare.state.showVisualDiff)} className="misc-action-button misc-fileleak-button">{compare.state.showVisualDiff ? '返回编辑' : '查看差异'}</Button>
      <Button size="small" onClick={() => copyOutput(compare.state.resultText)} disabled={!compare.state.resultText} className="misc-action-button misc-fileleak-button">复制结果</Button>
      <Button size="small" onClick={() => { compare.reset(); setDiffResult({ left: [], right: [] }); }} className="misc-action-button misc-action-button-danger misc-fileleak-button">清空</Button>
    </div>
  );

  const renderDedupControls = () => (
    <div className="tool-inline-actions tool-inline-actions-wrap text-processing-actions">
      <Select value={separatorDisplay(dedup.state.originalSeparator, dedup.state.customOriginalSep)} onChange={handleOriginalSeparatorChange} className="misc-plain-select" style={{ width: 136 }} size="small">
        {Object.keys(separatorMap).map((key) => <Option key={key} value={key}>原 {key}</Option>)}
      </Select>
      <Select value={separatorDisplay(dedup.state.targetSeparator, dedup.state.customTargetSep)} onChange={handleTargetSeparatorChange} className="misc-plain-select" style={{ width: 136 }} size="small">
        {Object.keys(separatorMap).map((key) => <Option key={key} value={key}>出 {key}</Option>)}
      </Select>
      <Button type="primary" size="small" onClick={handleDeduplicate} className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button">去重转换</Button>
      <Button size="small" onClick={handleChangeSeparator} className="swagger-flat-btn misc-fileleak-button">仅转换分隔符</Button>
      <Button size="small" onClick={() => copyOutput(dedup.state.outputText)} disabled={!dedup.state.outputText} className="swagger-flat-btn misc-fileleak-button">复制结果</Button>
      <Button size="small" onClick={dedup.reset} className="swagger-flat-btn misc-action-button-danger misc-fileleak-button">清空</Button>
    </div>
  );

  const renderRegexControls = () => (
    <div className="tool-inline-actions tool-inline-actions-wrap text-processing-actions">
      <Input
        value={regexState.state.pattern}
        onChange={(event) => regexState.updateField('pattern', event.target.value)}
        placeholder="正则表达式"
        size="small"
        prefix={<span style={{ fontWeight: 600, color: 'var(--primary)' }}>/</span>}
        suffix={<span style={{ fontWeight: 600, color: 'var(--primary)' }}>/{regexState.state.flags}</span>}
        style={{ fontFamily: 'monospace', fontSize: 11, minWidth: 280, flex: '1 1 280px' }}
      />
      <Select value={regexState.state.flags} onChange={(value) => regexState.updateField('flags', value)} style={{ width: 116 }} size="small">
        <Option value="g">全局</Option>
        <Option value="gi">全局+忽略</Option>
        <Option value="gm">全局+多行</Option>
        <Option value="gim">全部</Option>
        <Option value="i">忽略</Option>
        <Option value="">无标志</Option>
      </Select>
      <label className="text-processing-switch"><span>去重</span><Switch checked={regexState.state.deduplicate} onChange={(value) => regexState.updateField('deduplicate', value)} size="small" /></label>
      <Button type="primary" size="small" onClick={handleExtract} className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button">提取</Button>
      <Button size="small" onClick={() => setShowPresets(true)} className="swagger-flat-btn misc-fileleak-button">预设</Button>
      <Button size="small" onClick={() => copyOutput(regexState.state.outputText)} disabled={!regexState.state.outputText} className="swagger-flat-btn misc-fileleak-button">复制结果</Button>
      <Button size="small" onClick={regexState.reset} className="swagger-flat-btn misc-action-button-danger misc-fileleak-button">清空</Button>
    </div>
  );

  const renderControls = () => (
    <div className="results-first-controls text-processing-controls misc-tool-top-controls">
      <div className="tool-sidebar-card text-processing-control-card misc-tool-control-card">
        <div className="tool-sidebar-card-body compact">
          {renderModeTabs()}
          {activeMode === 'compare' ? renderCompareControls() : null}
          {activeMode === 'dedup' ? renderDedupControls() : null}
          {activeMode === 'regex' ? renderRegexControls() : null}
        </div>
      </div>
    </div>
  );

  const renderComparePane = () => {
    if (compare.state.showVisualDiff) {
      return (
        <div className="text-processing-diff-view">
          <div className="text-processing-diff-legend">
            <span><i className="removed" />删除</span>
            <span><i className="added" />新增</span>
            <span><i className="modified" />修改</span>
          </div>
          <div className="text-processing-diff-grid">
            <div className="tool-stretch-column">
              <div className="tool-page-header"><Text className="tool-page-label">原数据</Text><Text style={{ fontSize: 11, color: '#cf3d3d' }}>删除 {diffResult.left.filter((item) => item.type === 'removed').length} / 修改 {diffResult.left.filter((item) => item.type === 'modified').length}</Text></div>
              <div className="tool-page-diff-panel text-processing-diff-panel">
                {diffResult.left.length ? diffResult.left.map(renderDiffLine) : <div className="text-processing-empty">点击“生成可视化”开始对比</div>}
              </div>
            </div>
            <div className="tool-stretch-column">
              <div className="tool-page-header"><Text className="tool-page-label">新数据</Text><Text style={{ fontSize: 11, color: '#2f8f46' }}>新增 {diffResult.right.filter((item) => item.type === 'added').length} / 修改 {diffResult.right.filter((item) => item.type === 'modified').length}</Text></div>
              <div className="tool-page-diff-panel text-processing-diff-panel">
                {diffResult.right.length ? diffResult.right.map(renderDiffLine) : <div className="text-processing-empty">点击“生成可视化”开始对比</div>}
              </div>
            </div>
          </div>
        </div>
      );
    }

    return (
      <div className="results-first-text-grid three-pane">
        <div className="tool-stretch-column">
          <div className="tool-page-header"><Text className="tool-page-label">原数据</Text><Text className="tool-page-count-green">{originalCount} 条</Text></div>
          <TextArea value={compare.state.originalText} onChange={(event) => compare.updateField('originalText', event.target.value)} placeholder="输入原数据..." className="misc-plain-textarea tool-stretch-textarea" />
        </div>
        <div className="tool-stretch-column">
          <div className="tool-page-header"><Text className="tool-page-label">新数据</Text><Text className="tool-page-count-blue">{newCount} 条</Text></div>
          <TextArea value={compare.state.newText} onChange={(event) => compare.updateField('newText', event.target.value)} placeholder="输入新数据..." className="misc-plain-textarea tool-stretch-textarea" />
        </div>
        <div className="tool-stretch-column">
          <div className="tool-page-header"><Text className="tool-page-label">输出结果</Text><Space size={8}><Text className="tool-page-count-yellow">{resultCount} 条</Text></Space></div>
          <TextArea value={compare.state.resultText} readOnly placeholder="新增数据或拼接结果..." className="misc-plain-textarea tool-page-output tool-stretch-textarea" />
        </div>
      </div>
    );
  };

  const renderDedupPane = () => (
    <div className="results-first-text-grid">
      <div className="tool-stretch-column">
        <div className="tool-page-header"><Text className="tool-page-label">输入文本</Text><Text className="tool-page-count-green">{dedup.state.inputText.length} 字符</Text></div>
        <TextArea value={dedup.state.inputText} onChange={(event) => dedup.updateField('inputText', event.target.value)} placeholder="粘贴需要去重或转换分隔符的文本..." className="misc-plain-textarea tool-stretch-textarea" />
      </div>
      <div className="tool-stretch-column">
        <div className="tool-page-header"><Text className="tool-page-label">处理结果</Text><Text className="tool-page-count-blue">{dedup.state.stats.deduplicated} 条 / 删除 {dedup.state.stats.removed}</Text></div>
        <TextArea value={dedup.state.outputText} readOnly placeholder="结果" className="misc-plain-textarea tool-page-output tool-stretch-textarea" />
      </div>
    </div>
  );

  const renderRegexPane = () => (
    <div className="results-first-text-grid">
      <div className="tool-stretch-column">
        <div className="tool-page-header"><Text className="tool-page-label">输入文本</Text><Text className="tool-page-count-green">{regexState.state.inputText.length} 字符</Text></div>
        <TextArea value={regexState.state.inputText} onChange={(event) => regexState.updateField('inputText', event.target.value)} placeholder="粘贴需要提取的文本..." className="misc-plain-textarea tool-stretch-textarea" />
      </div>
      <div className="tool-stretch-column">
        <div className="tool-page-header"><Text className="tool-page-label">提取结果</Text><Text className="tool-page-count-blue">匹配 {regexState.state.stats.total} / 去重 {regexState.state.stats.unique}</Text></div>
        <TextArea value={regexState.state.outputText} readOnly placeholder="提取结果" className="misc-plain-textarea tool-page-output tool-stretch-textarea" />
      </div>
    </div>
  );

  const renderActivePane = () => {
    if (activeMode === 'compare') return renderComparePane();
    if (activeMode === 'dedup') return renderDedupPane();
    return renderRegexPane();
  };

  return (
    <MiscResultsWorkspace
      title="文本处理"
      meta={
        <>
          <span>对比 {originalCount}/{newCount}</span>
          <span>去重 {dedup.state.stats.deduplicated}</span>
          <span>正则 {regexState.state.stats.total}</span>
        </>
      }
    >
      {renderControls()}
      <div className="results-first-pane text-processing-pane">
        {renderActivePane()}
      </div>

      <Modal
        title="自定义分隔符"
        open={Boolean(customModal)}
        onOk={() => customModal && setCustomSeparator(customModal, tempCustomSep)}
        onCancel={() => setCustomModal(null)}
        width={320}
        okText="确定"
        cancelText="取消"
      >
        <Input value={tempCustomSep} onChange={(event) => setTempCustomSep(event.target.value)} placeholder="例如: || 或 ###" className="misc-plain-input" autoFocus />
      </Modal>

      <Modal title="选择正则预设" open={showPresets} onCancel={() => setShowPresets(false)} footer={null} width={680}>
        <div className="text-processing-preset-grid">
          {presetPatterns.map((preset) => (
            <Button key={preset.label} className="misc-action-button misc-fileleak-button text-processing-preset" onClick={() => handleSelectPreset(preset.value)}>
              <span>{preset.label}</span>
              <em>{preset.desc}</em>
            </Button>
          ))}
        </div>
      </Modal>
    </MiscResultsWorkspace>
  );
}
