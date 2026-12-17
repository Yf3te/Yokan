'use client';

import { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { useRouter } from 'next/navigation';
import { useTaskManager, TaskStatus, type Task } from '../../contexts/TaskManagerContext';

interface Props {
  open: boolean;
  onClose: () => void;
  anchorRef: React.RefObject<HTMLElement | null>;
}

const STATUS_ICON: Record<string, string> = {
  [TaskStatus.RUNNING]: '⟳',
  [TaskStatus.PENDING]: '○',
  [TaskStatus.COMPLETED]: '✓',
  [TaskStatus.FAILED]: '✗',
  [TaskStatus.CANCELLED]: '⊘',
};

const STATUS_COLOR: Record<string, string> = {
  [TaskStatus.RUNNING]: '#00bfff',
  [TaskStatus.PENDING]: '#8c8c8c',
  [TaskStatus.COMPLETED]: '#00ff88',
  [TaskStatus.FAILED]: '#ef4444',
  [TaskStatus.CANCELLED]: '#8c8c8c',
};

const STATUS_LABEL: Record<string, string> = {
  [TaskStatus.RUNNING]: '进行中',
  [TaskStatus.PENDING]: '等待中',
  [TaskStatus.COMPLETED]: '已完成',
  [TaskStatus.FAILED]: '失败',
  [TaskStatus.CANCELLED]: '已取消',
};

function TaskCard({ task, onNavigate }: { task: Task; onNavigate: (route: string) => void }) {
  const color = STATUS_COLOR[task.status] ?? '#8c8c8c';
  const icon = STATUS_ICON[task.status] ?? '?';
  const label = STATUS_LABEL[task.status] ?? task.status;
  const isSpinning = task.status === TaskStatus.RUNNING;

  return (
    <div className="task-monitor-card">
      <div className="task-monitor-card-head">
        <div className="task-monitor-card-main">
          <span className={isSpinning ? 'task-monitor-spin' : undefined} style={{ color, fontSize: 13, flexShrink: 0 }}>
            {icon}
          </span>
          <span className="task-monitor-card-name">{task.name}</span>
          <span className="task-monitor-card-label" style={{ color }}>
            {label}
          </span>
        </div>
        {task.metadata?.route && (
          <button className="task-monitor-card-route" onClick={() => onNavigate(task.metadata!.route)}>
            跳转 →
          </button>
        )}
      </div>
      {task.status === TaskStatus.RUNNING && task.progress > 0 && (
        <div className="task-monitor-card-progress">
          <div className="task-monitor-card-progress-bar" style={{ width: `${task.progress}%`, background: color }} />
        </div>
      )}
      {task.metadata?.summary && task.status === TaskStatus.COMPLETED && (
        <div className="task-monitor-card-note">{task.metadata.summary}</div>
      )}
      {task.error && task.status === TaskStatus.FAILED && (
        <div className="task-monitor-card-note task-monitor-card-error">{task.error}</div>
      )}
    </div>
  );
}

export function TaskMonitorPanel({ open, onClose, anchorRef }: Props) {
  const { tasks, clearCompletedTasks } = useTaskManager();
  const router = useRouter();
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handler = (e: MouseEvent) => {
      if (panelRef.current && !panelRef.current.contains(e.target as Node) &&
          anchorRef.current && !anchorRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, [open, onClose, anchorRef]);

  if (!open || typeof window === 'undefined') return null;

  const sorted = [...tasks].sort((a, b) => b.startTime - a.startTime);
  const anchor = anchorRef.current?.getBoundingClientRect();
  const bottom = anchor ? window.innerHeight - anchor.top + 8 : 80;
  const left = anchor ? anchor.left : 12;

  return createPortal(
    <div
      ref={panelRef}
      className="task-monitor-panel"
      style={{ bottom, left, width: 300, maxHeight: 420, zIndex: 9999 }}
    >
      <div className="task-monitor-panel-header">
        <span className="task-monitor-panel-title">任务监控</span>
        <button className="task-monitor-card-route" onClick={clearCompletedTasks}>清理已完成</button>
      </div>
      <div className="task-monitor-panel-body">
        {sorted.length === 0 ? (
          <div className="task-monitor-empty">暂无任务记录</div>
        ) : (
          sorted.map(task => <TaskCard key={task.id} task={task} onNavigate={(r) => { router.push(r); onClose(); }} />)
        )}
      </div>
    </div>,
    document.body
  );
}

