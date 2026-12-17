import React from 'react';
import { Empty, Tag } from 'antd';
import { EyeOutlined, ThunderboltOutlined } from '@ant-design/icons';
import Ansi from 'ansi-to-react';

import { colorizeTerminalLines, stripAnsiUnderline } from '../utils';

interface ToolOutputViewProps {
  data: any[];
  modal: any;
}

export function ToolOutputView({ data, modal }: ToolOutputViewProps) {
  const groupedByTool = data.reduce<Record<string, any[]>>((acc, item) => {
    let toolName = item.tool || item.tool_name || '';
    if (!toolName || toolName === 'tool_output') {
      toolName = item.source !== 'tool_output' ? item.source : '';
    }
    if (!toolName) {
      toolName = '外部工具输出';
    }

    if (!acc[toolName]) {
      acc[toolName] = [];
    }
    acc[toolName].push(item);
    return acc;
  }, {});

  const toolNames = Object.keys(groupedByTool);

  if (toolNames.length === 0) {
    return <Empty description="暂无外部工具输出" />;
  }

  return (
    <div
      style={{
        flex: 1,
        minHeight: 0,
        overflowY: 'auto',
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
        paddingRight: 4,
      }}
    >
      {toolNames.map((toolName) => {
        const items = groupedByTool[toolName];
        const command = items[0]?.command || items[0]?.cmd || '';
        const executionTime = items[0]?.execution_time || items[0]?.duration || '';
        const exitCode = items[0]?.exit_code ?? items[0]?.exitCode ?? '';

        return (
          <div
            key={toolName}
            onClick={() => {
              const output = items
                .map((item: any) => {
                  if (item.output) return item.output;
                  if (item.command_output) return item.command_output;
                  if (item.raw_output) return item.raw_output;
                  if (item.value) return item.value;
                  return JSON.stringify(item, null, 2);
                })
                .join('\n');

              const outputLines = output.split('\n').filter((line: string) => line.trim()).length;
              const hasAnsiCodes = /\x1b\[/.test(output);

              modal.info({
                title: `${toolName} (${outputLines} 行)`,
                icon: null,
                content: (
                  <div
                    className="terminal-output"
                    style={{
                      maxHeight: '60vh',
                      overflow: 'auto',
                      borderRadius: 4,
                      border: '1px solid #30363d',
                    }}
                  >
                    {hasAnsiCodes ? (
                      <Ansi useClasses>{stripAnsiUnderline(output)}</Ansi>
                    ) : (
                      colorizeTerminalLines(output).map((item, index) => (
                        <div
                          key={`${toolName}-${index}`}
                          style={{
                            color: item.color,
                            fontWeight: item.fontWeight,
                            minHeight: 18,
                            padding: '1px 0',
                          }}
                        >
                          {item.line || ' '}
                        </div>
                      ))
                    )}
                  </div>
                ),
                width: 900,
                okText: '关闭',
                maskClosable: true,
              });
            }}
            style={{
              padding: '10px 12px',
              cursor: 'pointer',
              transition: 'all 0.2s ease',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              borderRadius: 10,
              border: '1px solid var(--settlement-line)',
              background: 'var(--settlement-subtle)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <div
                style={{
                  width: 30,
                  height: 30,
                  borderRadius: 8,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  border: '1px solid var(--settlement-line)',
                  background: 'rgba(14, 165, 233, 0.1)',
                }}
              >
                <ThunderboltOutlined style={{ fontSize: 14, color: '#38bdf8' }} />
              </div>
              <div>
                <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--settlement-text)' }}>
                  {toolName}
                </div>
                {command && (
                  <div
                    style={{
                      fontSize: 11,
                      fontFamily: 'var(--font-geist-mono)',
                      color: 'var(--settlement-muted)',
                      maxWidth: 460,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    $ {command}
                  </div>
                )}
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              {executionTime && (
                <Tag>
                  {typeof executionTime === 'number' ? `${executionTime.toFixed(1)}s` : executionTime}
                </Tag>
              )}
              {exitCode !== '' && <Tag color={exitCode === 0 ? 'success' : 'error'}>Exit: {exitCode}</Tag>}
                <Tag color="blue">{items.length} 行</Tag>
              <EyeOutlined style={{ fontSize: 14, color: 'var(--settlement-muted)' }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}
