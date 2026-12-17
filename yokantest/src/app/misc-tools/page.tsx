'use client';

import {
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { App, Button } from 'antd';
import { useEffect, useMemo, useState } from 'react';

import { MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import { copyTextToClipboard } from '@/utils/clipboard';

import {
  autoSortAssets,
  countLines,
  DEFAULT_DRAFT,
  normalizeMultilineText,
  type SortBucketKey,
  type SortDraft,
} from './assetSorterModel';
import styles from './page.module.css';

type SortBucket = {
  key: SortBucketKey;
  title: string;
  placeholder: string;
  filename: string;
};

type SortColumn = {
  key: string;
  buckets: SortBucket[];
};

const STORAGE_KEY = 'misc-tools-asset-sorting-workspace';

const COLUMNS: SortColumn[] = [
  {
    key: 'left',
    buckets: [
      {
        key: 'urlAddresses',
        title: 'URL地址',
        placeholder: 'https://example.com\nhttps://app.example.com/login',
        filename: 'url-addresses.txt',
      },
      {
        key: 'mainDomains',
        title: '主域名',
        placeholder: 'example.com\nexample.edu.cn',
        filename: 'main-domains.txt',
      },
    ],
  },
  {
    key: 'middle',
    buckets: [
      {
        key: 'subdomains',
        title: '子域名',
        placeholder: 'api.example.com\nxg.example.edu.cn',
        filename: 'subdomains.txt',
      },
      {
        key: 'ipAddresses',
        title: 'IP地址',
        placeholder: '192.168.1.10\n8.8.8.8',
        filename: 'ip-addresses.txt',
      },
    ],
  },
  {
    key: 'right',
    buckets: [
      {
        key: 'subdomainIpCompact',
        title: '子域名&IP(收缩模式)',
        placeholder: 'jw.example.edu.cn 203.0.113.200\nxg.example.edu.cn 203.0.113.201',
        filename: 'subdomain-ip-compact.txt',
      },
      {
        key: 'cSegments',
        title: 'C段地址',
        placeholder: '192.168.1.0/24\n203.0.113.0/24',
        filename: 'c-segments.txt',
      },
    ],
  },
];

function downloadTextFile(filename: string, content: string) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

export default function MiscToolsPage() {
  const { message } = App.useApp();
  const [rawInput, setRawInput] = useState('');
  const [draft, setDraft] = useState<SortDraft>(DEFAULT_DRAFT);

  useEffect(() => {
    if (typeof window === 'undefined') return;

    const rawWorkspace = window.localStorage.getItem(STORAGE_KEY);
    if (rawWorkspace) {
      try {
        const parsed = JSON.parse(rawWorkspace) as {
          rawInput?: string;
          draft?: Partial<SortDraft>;
        };
        setRawInput(parsed.rawInput || '');
        setDraft({ ...DEFAULT_DRAFT, ...(parsed.draft || {}) });
        return;
      } catch {
        // noop
      }
    }

    const legacyDraft = window.localStorage.getItem('misc-tools-asset-sorting-draft');
    if (legacyDraft) {
      try {
        const parsed = JSON.parse(legacyDraft) as Partial<SortDraft>;
        setDraft({ ...DEFAULT_DRAFT, ...parsed });
      } catch {
        setDraft(DEFAULT_DRAFT);
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    window.localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ rawInput, draft })
    );
  }, [draft, rawInput]);

  const bucketCounts = useMemo(
    () =>
      Object.fromEntries(
        Object.entries(draft).map(([key, value]) => [key, countLines(value)])
      ) as Record<SortBucketKey, number>,
    [draft]
  );

  const updateBucket = (key: SortBucketKey, value: string) => {
    setDraft((current) => ({
      ...current,
      [key]: value,
    }));
  };

  const handleAutoSort = () => {
    const nextDraft = autoSortAssets(rawInput);
    setDraft(nextDraft);
    message.success('资产已自动分拣');
  };

  const handleClearWorkspace = () => {
    setRawInput('');
    setDraft(DEFAULT_DRAFT);
    message.success('已清空分拣工作台');
  };

  const copyBucket = async (bucket: SortBucket) => {
    const content = draft[bucket.key];
    if (!content.trim()) {
      message.warning(`${bucket.title} 暂无内容`);
      return;
    }

    const ok = await copyTextToClipboard(content);
    ok ? message.success(`${bucket.title} 已复制`) : message.error('复制失败');
  };

  const clearBucket = (bucket: SortBucket) => {
    updateBucket(bucket.key, '');
    message.success(`${bucket.title} 已清空`);
  };

  const exportBucket = (bucket: SortBucket) => {
    const content = draft[bucket.key];
    if (!content.trim()) {
      message.warning(`${bucket.title} 暂无内容`);
      return;
    }

    downloadTextFile(bucket.filename, content);
    message.success(`${bucket.title} 已导出`);
  };

  return (
    <MiscResultsWorkspace
      title="杂项工具"
      meta={
        <>
          <span>资产分拣</span>
          <span>输入 {countLines(rawInput)}</span>
          <span>输出 {Object.values(bucketCounts).reduce((sum, value) => sum + value, 0)}</span>
        </>
      }
    >
      <div className={styles.assetSorterWorkspace}>
        <section className={styles.rawInputPanel}>
          <div className={styles.rawInputHeader}>
            <div className={styles.rawInputTitle}>原始输入</div>
            <div className={styles.rawInputActions}>
              <Button size="small" type="primary" icon={<ThunderboltOutlined />} onClick={handleAutoSort} className="tool-page-primary-btn misc-fileleak-button">
                一键分拣
              </Button>
              <Button size="small" danger icon={<DeleteOutlined />} onClick={handleClearWorkspace} className="misc-action-button misc-action-button-danger misc-fileleak-button">
                清空全部
              </Button>
            </div>
          </div>
          <textarea
            value={rawInput}
            onChange={(event) => setRawInput(event.target.value)}
            onBlur={(event) => setRawInput(normalizeMultilineText(event.target.value))}
            placeholder={'每行一条资产，可直接粘贴\nhttps://app.example.com/login\nexample.com [主域名]\n203.0.113.200 <- jw.example.edu.cn\n192.168.1.1'}
            className={`${styles.rawInputTextarea} misc-plain-textarea`}
            spellCheck={false}
          />
        </section>

        <div className={styles.assetSorterShell}>
          {COLUMNS.map((column) => (
            <section key={column.key} className={styles.assetSorterColumn}>
            {column.buckets.map((bucket) => (
              <div key={bucket.key} className={styles.assetSorterPanel}>
                <div className={styles.assetSorterPanelHeader}>
                  <div className={styles.assetSorterPanelTitle}>{bucket.title}</div>
                  <div className={styles.assetSorterPanelTools}>
                    <span className={styles.assetSorterCount}>{bucketCounts[bucket.key]}</span>
                      <Button size="small" type="text" icon={<CopyOutlined />} onClick={() => void copyBucket(bucket)} className="misc-fileleak-button" />
                      <Button size="small" type="text" icon={<DownloadOutlined />} onClick={() => exportBucket(bucket)} className="misc-fileleak-button" />
                      <Button size="small" type="text" danger icon={<DeleteOutlined />} onClick={() => clearBucket(bucket)} className="misc-fileleak-button" />
                    </div>
                  </div>

                  <textarea
                    value={draft[bucket.key]}
                    onChange={(event) => updateBucket(bucket.key, event.target.value)}
                    onBlur={(event) =>
                      updateBucket(bucket.key, normalizeMultilineText(event.target.value))
                    }
                    placeholder={bucket.placeholder}
                    className={`${styles.assetSorterTextarea} misc-plain-textarea`}
                    spellCheck={false}
                  />
                </div>
              ))}
            </section>
          ))}
        </div>
      </div>
    </MiscResultsWorkspace>
  );
}
