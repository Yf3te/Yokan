'use client';
import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Button, Input, InputNumber, Tag, Space, Checkbox,
  App, Modal, Progress, Drawer, Tooltip
} from 'antd';
import {
  ThunderboltOutlined, StopOutlined, ExportOutlined,
  ImportOutlined, SettingOutlined,
  CopyOutlined, InfoCircleOutlined
} from '@ant-design/icons';
import { useTheme } from 'next-themes';
import apiService from '@/app/api/apiService';
import { useToolState, usePersistentStateEx } from '@/hooks/usePersistentState';
import { persistentGet, persistentDelete, persistentSet } from '@/utils/persistentCache';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { copyTextToClipboard } from '@/utils/clipboard';
import { useBufferedResultPersistence } from '@/hooks/useBufferedResultPersistence';

const { TextArea } = Input;

interface ServiceItem {
  name: string;
  port: number;
  category: string;
  has_dict?: boolean;
  capability?: 'full' | 'partial' | 'probe' | 'reserved';
  note?: string;
}

interface BruteResult {
  id: number;
  ip: string;
  port: number;
  service: string;
  username: string;
  password: string;
  banner: string;
  cmd_exec: string;
  success: boolean;
  time: string;
}

interface ServiceStats {
  total: number;
  done: number;
  alive: number;
  crack: number;
}

interface BruteTask {
  id: string;
  status: string;
  results: BruteResult[];
  total_alive: number;
  total_crack: number;
  total_queue: number;
  done_queue: number;
  total_results: number; // 🔥 后端结果总数，用于增量游标同步
  start_time: string;
  end_time?: string;
  service_progress?: Record<string, ServiceStats>;
}

interface TaskStats {
  total_alive: number;
  total_crack: number;
  total_queue: number;
  done_queue: number;
  service_progress: Record<string, ServiceStats>;
}

// 服务列表（与后端保持一致）
const SERVICE_LIST: ServiceItem[] = [
  { name: 'SSH', port: 22, category: 'remote' },
  { name: 'RDP', port: 3389, category: 'remote' },
  { name: 'SMB', port: 445, category: 'remote' },
  { name: 'FTP', port: 21, category: 'file' },
  { name: 'Telnet', port: 23, category: 'remote' },
  { name: 'WinRM', port: 5985, category: 'remote' },
  { name: 'VNC', port: 5900, category: 'remote' },
  { name: 'MYSQL', port: 3306, category: 'db' },
  { name: 'SQLServer', port: 1433, category: 'db' },
  { name: 'PostgreSQL', port: 5432, category: 'db' },
  { name: 'Oracle', port: 1521, category: 'db' },
  { name: 'DMSQL', port: 5236, category: 'db' },
  { name: 'MongoDB', port: 27017, category: 'db' },
  { name: 'Redis', port: 6379, category: 'db' },
  { name: 'MemCached', port: 11211, category: 'db' },
  { name: 'Elasticsearch', port: 9200, category: 'db' },
  { name: 'LDAP', port: 389, category: 'other' },
  { name: 'LDAPS', port: 636, category: 'other' },
  { name: 'Rsync', port: 873, category: 'other' },
  { name: 'SNMP', port: 161, category: 'other' },
  { name: 'SVN', port: 3690, category: 'file' },
  { name: 'Tomcat', port: 8080, category: 'web' },
  { name: 'WebLogic', port: 7001, category: 'web' },
  { name: 'Jboss', port: 8081, category: 'web' },
  { name: 'Docker', port: 2375, category: 'middleware' },
  { name: 'Neo4j', port: 7474, category: 'db' },
  { name: 'Zookeeper', port: 2181, category: 'middleware' },
  { name: 'ActiveMQ', port: 61613, category: 'middleware' },
  { name: 'Kafka', port: 9092, category: 'middleware' },
  { name: 'RabbitMQ', port: 5672, category: 'middleware' },
  { name: 'MQTT', port: 1883, category: 'middleware' },
  { name: 'RTSP', port: 554, category: 'other' },
  { name: 'Socks5', port: 1080, category: 'other' },
  { name: 'SMTP', port: 25, category: 'mail' },
  { name: 'POP3', port: 110, category: 'mail' },
  { name: 'IMAP', port: 143, category: 'mail' },
  { name: 'SMTP_SSL', port: 465, category: 'mail' },
  { name: 'POP3_SSL', port: 995, category: 'mail' },
  { name: 'IMAP_SSL', port: 993, category: 'mail' },
  { name: 'Webdav', port: 80, category: 'web' },
  { name: 'RouterOS', port: 8291, category: 'other' },
];

const defaultCustomPorts: Record<string, number> = {};
SERVICE_LIST.forEach(s => { defaultCustomPorts[s.name] = s.port; });

// 持久化状态
interface BruteForceState {
  selectedServices: string[];
  targets: string;
  threads: number;
  timeout: number;
  onlyOne: boolean;
  cmdExec: string;
  oracleService: string;
  customPorts: Record<string, number>;
  customUsernames: string;
  customPasswords: string;
  results: BruteResult[];
}

const defaultBruteForceState: BruteForceState = {
  selectedServices: [],
  targets: '',
  threads: 10,
  timeout: 3000,
  onlyOne: true,
  cmdExec: 'whoami',
  oracleService: 'orcl',
  customPorts: defaultCustomPorts,
  customUsernames: '',
  customPasswords: '',
  results: [],
};

const defaultTaskStats: TaskStats = {
  total_alive: 0,
  total_crack: 0,
  total_queue: 0,
  done_queue: 0,
  service_progress: {},
};

const mergeBruteResults = (current: BruteResult[], incoming: BruteResult[]) => {
  const merged = new Map<string, BruteResult>();
  for (const item of current || []) {
    merged.set(`${item.id || ''}:${item.ip}:${item.port}:${item.service}:${item.username}:${item.password}`, item);
  }
  for (const item of incoming || []) {
    merged.set(`${item.id || ''}:${item.ip}:${item.port}:${item.service}:${item.username}:${item.password}`, item);
  }
  return Array.from(merged.values()).sort((a, b) => (a.id || 0) - (b.id || 0));
};

export default function BruteForcePage() {
  const { message } = App.useApp();
  const { theme } = useTheme();
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);

  const { state, updateField } = useToolState<BruteForceState>(
    'brute-force', defaultBruteForceState,
    { driver: 'indexeddb', debounceMs: 800, compress: true, stripKeys: ['results'] }
  );
  const [lastTaskId, setLastTaskId, , lastTaskIdMeta] = usePersistentStateEx<string | null>(
    'yokan:brute-force:lastTaskId', null, { driver: 'indexeddb', debounceMs: 0 }
  );

  const {
    selectedServices = [], targets = '', threads = 10, timeout = 3000,
    onlyOne = true, cmdExec = 'whoami', oracleService = 'orcl',
    customPorts = defaultCustomPorts, customUsernames = '', customPasswords = '',
  } = state;

  // 运行时状态 + 任务状态持久化
  const [services, setServices] = useState<ServiceItem[]>(SERVICE_LIST);
  const [dictService, setDictService] = useState<string>(''); // 字典配置弹窗当前选中服务
  const [dictUserContent, setDictUserContent] = useState('');
  const [dictPassContent, setDictPassContent] = useState('');
  const [dictLoading, setDictLoading] = useState(false);
  const [dictSaving, setDictSaving] = useState(false);
  const [taskStatus, setTaskStatus, , taskStatusMeta] = usePersistentStateEx<string>(
    'yokan:brute-force:taskStatus', 'idle', { driver: 'indexeddb', debounceMs: 0 }
  );
  const [taskStats, setTaskStats] = usePersistentStateEx<TaskStats>(
    'yokan:brute-force:taskStats', defaultTaskStats, { driver: 'indexeddb', debounceMs: 300, compress: true }
  );
  const [elapsed, setElapsed] = usePersistentStateEx<number>(
    'yokan:brute-force:elapsed', 0, { driver: 'indexeddb', debounceMs: 500 }
  );
  const [resultsCursor, setResultsCursor] = usePersistentStateEx<number>(
    'yokan:brute-force:resultCursor', 0, { driver: 'indexeddb', debounceMs: 0 }
  );
  const [results, setResults] = useState<BruteResult[]>([]);
  const resultsRef = useRef<BruteResult[]>([]);
  const [dictModalOpen, setDictModalOpen] = useState(false);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [detailRecord, setDetailRecord] = useState<BruteResult | null>(null);
  // 交互终端状态
  const [termInput, setTermInput] = useState('');
  const [termHistory, setTermHistory] = useState<{ cmd: string; output: string; ts: string }[]>([]);
  const [termLoading, setTermLoading] = useState(false);
  const termOutputRef = useRef<HTMLDivElement>(null);

  // 使用 next-themes 的 theme 状态
  const isDark = theme === 'dark';

  // 打开 Drawer 时重置终端并预填初始输出
  const openDetail = (r: BruteResult) => {
    setDetailRecord(r);
    setTermInput('');
    const init: { cmd: string; output: string; ts: string }[] = [];
    if (r.banner) init.push({ cmd: '# Banner', output: r.banner, ts: r.time || '' });
    if (r.cmd_exec) init.push({ cmd: cmdExec || 'exec', output: r.cmd_exec, ts: r.time || '' });
    setTermHistory(init);
  };

  // 服务命令建议
  const SERVICE_CMD_HINTS: Record<string, string[]> = {
    ssh:        ['whoami', 'id', 'uname -a', 'hostname', 'ip addr', 'cat /etc/passwd', 'cat /etc/shadow', 'ls /home', 'ps aux', 'netstat -tlnp', 'find / -perm -4000 2>/dev/null'],
    ftp:        ['pwd', 'ls -la'],
    mysql:      ['SELECT user()', 'SELECT version()', 'SHOW DATABASES', 'SELECT @@hostname', 'SHOW GRANTS FOR CURRENT_USER()', 'SELECT * FROM mysql.user LIMIT 5'],
    postgresql: ['SELECT current_user', 'SELECT version()', 'SELECT datname FROM pg_database', 'SELECT usename,usesuper FROM pg_user', 'SELECT current_database()'],
    mssql:      ['SELECT @@version', 'SELECT SYSTEM_USER', 'SELECT name FROM master.dbo.sysdatabases', "EXEC xp_cmdshell 'whoami'", 'SELECT * FROM sys.syslogins'],
    sqlserver:  ['SELECT @@version', 'SELECT SYSTEM_USER', 'SELECT name FROM master.dbo.sysdatabases', "EXEC xp_cmdshell 'whoami'"],
    oracle:     ['SELECT user FROM dual', 'SELECT * FROM v$version', 'SELECT name FROM v$database', 'SELECT username FROM dba_users', 'SELECT table_name FROM dba_tables WHERE rownum<=10', 'SELECT * FROM session_privs'],
    redis:      ['INFO server', 'INFO keyspace', 'KEYS *', 'CONFIG GET *', 'CLIENT LIST', 'DBSIZE'],
    mongodb:    ['db.serverStatus()', 'show dbs', 'show collections', 'db.getUsers()', 'db.version()'],
    telnet:     ['whoami', 'id', 'uname -a', 'cat /etc/passwd'],
    winrm:      ['whoami', 'hostname', 'ipconfig', 'net user', 'net localgroup administrators'],
  };

  // 执行终端命令
  const execTermCmd = async (cmd?: string) => {
    const r = detailRecord;
    if (!r) return;
    const finalCmd = (cmd ?? termInput).trim();
    if (!finalCmd) return;
    setTermInput('');
    setTermLoading(true);
    const ts = new Date().toLocaleTimeString();
    try {
      const axRes = await apiService.bruteForce.exec({
        host: r.ip, port: r.port, service: r.service.toLowerCase(),
        username: r.username, password: r.password, cmd: finalCmd,
      });
      let output = axRes?.data?.output ?? '(无输出)';

      // 🔥 处理后端返回的数据格式
      if (Array.isArray(output)) {
        // 如果是数组（字节数组），转换为字符串
        output = String.fromCharCode(...output);
      } else if (typeof output === 'object' && output !== null) {
        // 如果是对象，尝试转换为 JSON 字符串
        output = JSON.stringify(output, null, 2);
      } else if (typeof output !== 'string') {
        // 其他类型转换为字符串
        output = String(output);
      }

      setTermHistory(prev => [...prev, { cmd: finalCmd, output, ts }]);
    } catch {
      setTermHistory(prev => [...prev, { cmd: finalCmd, output: '执行失败：网络错误', ts }]);
    } finally {
      setTermLoading(false);
      setTimeout(() => termOutputRef.current?.scrollTo({ top: 999999, behavior: 'smooth' }), 50);
    }
  };

  const pollingRef = useRef<NodeJS.Timeout | null>(null);
  const timerRef = useRef<NodeJS.Timeout | null>(null);
  const activeTaskIdRef = useRef<string | null>(null);
  const taskStartTimeRef = useRef<number>(Date.now());
  const restoredRef = useRef(false);
  const resultsSinceRef = useRef(resultsCursor); // 🔥 追踪已拉取的结果索引，用于增量拉取
  const resultPersistence = useBufferedResultPersistence<BruteResult>({
    storageKey: 'misc-tool-results:brute-force',
    taskId: lastTaskId,
    chunkFlushCount: 50,
    chunkFlushMs: 5000,
  });

  const running = taskStatus === 'running';

  // 统一清理（组件卸载）
  useEffect(() => {
    return () => {
      if (pollingRef.current) clearInterval(pollingRef.current);
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, []);

  useEffect(() => {
    resultsSinceRef.current = resultsCursor;
  }, [resultsCursor]);

  useEffect(() => {
    resultsRef.current = results;
  }, [results]);

  useEffect(() => {
    if (lastTaskId && taskStatus === 'running') {
      activeTaskIdRef.current = lastTaskId;
    } else if (taskStatus !== 'running') {
      activeTaskIdRef.current = null;
    }
  }, [lastTaskId, taskStatus]);

  useEffect(() => {
    if (results.length > 0 && resultsSinceRef.current === 0) {
      resultsSinceRef.current = results.length;
      setResultsCursor(results.length);
    }
  }, [results.length, setResultsCursor]);

  // 从端口扫描页面接收目标（通过 IndexedDB）
  useEffect(() => {
    persistentGet<string>('yokan:brute-force-targets').then(saved => {
      if (saved) {
        updateField('targets', saved);
        persistentDelete('yokan:brute-force-targets');
        message.success('已从端口扫描导入目标');
      }
    });
  }, []);

  // 加载服务列表（带 has_dict 标记）
  useEffect(() => {
    apiService.bruteForce.getServices()
      .then((axRes: { data: { success: boolean; services: ServiceItem[] } }) => {
        const res = axRes?.data;
        if (res?.success && res.services?.length) {
          const meta: Record<string, Partial<ServiceItem>> = {};
          res.services.forEach((s: ServiceItem) => { meta[s.name.toLowerCase()] = { has_dict: !!s.has_dict, capability: s.capability, note: s.note }; });
          setServices(SERVICE_LIST.map(s => ({ ...s, ...meta[s.name.toLowerCase()] })));
        }
      }).catch(() => {});
  }, []);

  // 拉取任务状态并更新 state（🔥 增量拉取结果）
  const fetchTaskStatus = useCallback(async (taskId: string) => {
    if (!activeTaskIdRef.current || activeTaskIdRef.current !== taskId) {
      return;
    }

    try {
      const axRes = await apiService.bruteForce.getTaskStatus(taskId, resultsSinceRef.current);
      if (!activeTaskIdRef.current || activeTaskIdRef.current !== taskId) {
        return;
      }
      const res = axRes?.data;
      if (res?.success && res.task) {
        const task: BruteTask = res.task;
        setTaskStats({
          total_alive: task.total_alive,
          total_crack: task.total_crack,
          total_queue: task.total_queue,
          done_queue: task.done_queue,
          service_progress: task.service_progress || {},
        });
        // 🔥 增量追加新结果；如果恢复时 since=0 返回全量，也会按 key 去重保留完整输出。
        const newResults: BruteResult[] = task.results || [];
        if (newResults.length > 0) {
          resultPersistence.appendChunk(newResults, taskId);
          const mergedResults = mergeBruteResults(resultsRef.current, newResults);
          if (mergedResults !== resultsRef.current) {
            resultsRef.current = mergedResults;
            setResults(mergedResults);
          }
        }
        const nextCursor = task.total_results ?? Math.max(resultsSinceRef.current, resultsRef.current.length);
        resultsSinceRef.current = nextCursor;
        setResultsCursor(nextCursor);
        if (task.status !== 'running') {
          activeTaskIdRef.current = null;
          await resultPersistence.saveFinal(resultsRef.current, taskId);
          setTaskStatus(task.status);
          if (task.status === 'completed') {
            if (taskManagerIdRef.current) {
              updateTask(taskManagerIdRef.current, {
                status: TaskStatus.COMPLETED,
                progress: 100,
                metadata: { route: '/misc-tools/brute-force', summary: `破解 ${task.total_crack ?? 0} 个账户` },
              });
            }
            if ((task.total_crack ?? 0) > 0) {
              message.success(`爆破完成，成功破解 ${task.total_crack} 个账户`);
            } else {
              message.info('爆破完成，未发现有效凭据');
            }
          }
        } else if (taskManagerIdRef.current && task.total_queue > 0) {
          updateTask(taskManagerIdRef.current, {
            status: TaskStatus.RUNNING,
            progress: Math.round((task.done_queue / task.total_queue) * 100),
          });
        }
      }
    } catch {}
  }, [message, resultPersistence.appendChunk, resultPersistence.saveFinal, setResultsCursor, setTaskStatus, updateTask]);

  // 轮询：taskStatus === 'running' 时自动启动，其他状态自动停止
  useEffect(() => {
    const isTerminal = taskStatus === 'idle' || taskStatus === 'completed'
      || taskStatus === 'stopped' || taskStatus === 'failed';
    if (!lastTaskId || isTerminal) {
      if (pollingRef.current) { clearInterval(pollingRef.current); pollingRef.current = null; }
      return;
    }
    pollingRef.current = setInterval(() => fetchTaskStatus(lastTaskId), 1500);
    return () => {
      if (pollingRef.current) { clearInterval(pollingRef.current); pollingRef.current = null; }
    };
  }, [lastTaskId, taskStatus, fetchTaskStatus]);

  // 计时器：taskStatus === 'running' 时启动
  useEffect(() => {
    if (taskStatus !== 'running') {
      if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
      return;
    }
    timerRef.current = setInterval(
      () => setElapsed(Math.floor((Date.now() - taskStartTimeRef.current) / 1000)),
      1000
    );
    return () => {
      if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    };
  }, [taskStatus]);

  // 恢复上次任务（lastTaskId 从 IndexedDB 异步 hydrate 后触发）
  useEffect(() => {
    if (!lastTaskIdMeta.hydrated || !taskStatusMeta.hydrated || !lastTaskId || restoredRef.current) return;
    restoredRef.current = true;

    const restoreTask = async () => {
      const saved = await resultPersistence.restore(taskStatus === 'running' ? 'both' : 'final');
      if (saved.length > 0) {
        const restored = mergeBruteResults([], saved);
        resultsRef.current = restored;
        setResults(restored);
        if (taskStatus === 'running' && resultsSinceRef.current === 0) {
          resultsSinceRef.current = restored.length;
          setResultsCursor(restored.length);
        }
      }

      const axRes = await apiService.bruteForce.getTaskStatus(lastTaskId, resultsSinceRef.current);
        if (taskStatus === 'running') {
          activeTaskIdRef.current = lastTaskId;
        }
        const res = axRes?.data;
        if (res?.success && res.task) {
          const task: BruteTask = res.task;
          setTaskStats({
            total_alive: task.total_alive,
            total_crack: task.total_crack,
            total_queue: task.total_queue,
            done_queue: task.done_queue,
            service_progress: task.service_progress || {},
          });
          const allResults = task.results || [];
          if (task.status === 'running' && allResults.length > 0) {
            resultPersistence.appendChunk(allResults, lastTaskId);
          }
          const mergedResults = mergeBruteResults(resultsRef.current, allResults);
          if (mergedResults !== resultsRef.current) {
            resultsRef.current = mergedResults;
            setResults(mergedResults);
          }
          const nextCursor = task.total_results ?? Math.max(resultsSinceRef.current, resultsRef.current.length);
          resultsSinceRef.current = nextCursor;
          setResultsCursor(nextCursor);
          // 从任务实际开始时间恢复计时器基准，防止重进页面后从 0 重算
          if (task.start_time) {
            const startMs = new Date(task.start_time).getTime();
            taskStartTimeRef.current = startMs;
            const endMs = task.end_time ? new Date(task.end_time).getTime() : Date.now();
            setElapsed(Math.floor((endMs - startMs) / 1000));
          }
          if (task.status !== 'running') {
            activeTaskIdRef.current = null;
            await resultPersistence.saveFinal(resultsRef.current, lastTaskId);
          }
          setTaskStatus(task.status); // 若 'running'，轮询 + 计时器 useEffect 自动启动
        }
    };

    restoreTask().catch(() => {});
  }, [lastTaskId, lastTaskIdMeta.hydrated, resultPersistence.appendChunk, resultPersistence.restore, resultPersistence.saveFinal, setResultsCursor, setTaskStatus, taskStatus, taskStatusMeta.hydrated]);

  const handleCrack = async () => {
    if (!targets.trim()) { message.warning('请输入目标'); return; }
    if (selectedServices.length === 0) { message.warning('请选择至少一个服务'); return; }
    const targetList = targets.split(/[\n,，]/).map(t => t.trim()).filter(Boolean);
    const previousTaskId = activeTaskIdRef.current || (taskStatus === 'running' ? lastTaskId : null);
    activeTaskIdRef.current = null;
    if (pollingRef.current) { clearInterval(pollingRef.current); pollingRef.current = null; }
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    if (previousTaskId) {
      void apiService.bruteForce.stopTask(previousTaskId).catch(() => {});
    }

    try {
      const custom_ports: Record<string, number> = {};
      selectedServices.forEach(s => {
        const p = customPorts[s];
        if (p) custom_ports[s.toLowerCase()] = p;
      });
      const usernames = customUsernames.trim()
        ? customUsernames.split('\n').map(s => s.trim()).filter(Boolean) : [];
      const passwords = customPasswords.trim()
        ? customPasswords.split('\n').map(s => s.trim()).filter(Boolean) : [];
      const axRes = await apiService.bruteForce.start({
        targets: targetList,
        services: selectedServices.map(s => s.toLowerCase()),
        threads, timeout, only_one: onlyOne,
        cmd_exec: cmdExec, oracle_service: oracleService,
        custom_ports,
        ...(usernames.length ? { usernames } : {}),
        ...(passwords.length ? { passwords } : {}),
      });
      const res = axRes?.data;
      if (res?.success) {
        activeTaskIdRef.current = res.task_id;
        taskStartTimeRef.current = Date.now();
        setElapsed(0);
        setResults([]);
        resultsRef.current = [];
        void resultPersistence.clearAll();
        resultsSinceRef.current = 0; // 🔥 重置增量游标
        setResultsCursor(0);
        setTaskStats(defaultTaskStats);
        setLastTaskId(res.task_id);
        void persistentSet('yokan:brute-force:lastTaskId', res.task_id);
        setTaskStatus('running');
        taskManagerIdRef.current = addTask({
          name: '密码爆破',
          type: 'brute-force',
          metadata: { route: '/misc-tools/brute-force' },
        });
        message.success(res.message || '任务已启动');
      } else {
        message.error(res?.message || '启动失败');
      }
    } catch (e: unknown) {
      message.error('请求失败: ' + (e instanceof Error ? e.message : String(e)));
    }
  };

  const handleStop = async () => {
    const currentTaskId = activeTaskIdRef.current || lastTaskId;
    if (!currentTaskId) return;
    activeTaskIdRef.current = null;
    if (pollingRef.current) { clearInterval(pollingRef.current); pollingRef.current = null; }
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    setTaskStatus('stopped');
    setLastTaskId(null);
    void persistentDelete('yokan:brute-force:lastTaskId');
    void resultPersistence.saveFinal(resultsRef.current, currentTaskId);
    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, { status: TaskStatus.CANCELLED });
    }
    try {
      await apiService.bruteForce.stopTask(currentTaskId);
    } catch {}
  };

  // 加载某服务的字典内容
  const loadServiceDict = useCallback(async (serviceName: string) => {
    setDictService(serviceName);
    setDictUserContent('');
    setDictPassContent('');
    setDictLoading(true);
    try {
      const axRes = await apiService.bruteForce.getServiceDict(serviceName.toLowerCase());
      const res = axRes?.data;
      if (res?.success) {
        setDictUserContent(res.user_content || '');
        setDictPassContent(res.pass_content || '');
      }
    } catch {
      message.error('加载字典失败');
    } finally {
      setDictLoading(false);
    }
  }, [message]);

  // 保存某服务的字典内容
  const saveServiceDict = useCallback(async () => {
    if (!dictService) return;
    setDictSaving(true);
    try {
      const axRes = await apiService.bruteForce.updateServiceDict(dictService.toLowerCase(), {
        user_content: dictUserContent,
        pass_content: dictPassContent,
      });
      const res = axRes?.data;
      if (res?.success) {
        message.success(`${dictService} 字典已保存`);
        // 刷新 has_dict 标记
        apiService.bruteForce.getServices()
          .then((r: { data: { success: boolean; services: ServiceItem[] } }) => {
            const data = r?.data;
            if (data?.success && data.services?.length) {
              const meta: Record<string, Partial<ServiceItem>> = {};
              data.services.forEach((s: ServiceItem) => { meta[s.name.toLowerCase()] = { has_dict: !!s.has_dict, capability: s.capability, note: s.note }; });
              setServices(SERVICE_LIST.map(s => ({ ...s, ...meta[s.name.toLowerCase()] })));
            }
          }).catch(() => {});
      } else {
        message.error(res?.message || '保存失败');
      }
    } catch {
      message.error('保存失败');
    } finally {
      setDictSaving(false);
    }
  }, [dictService, dictUserContent, dictPassContent, message]);

  const handleExport = async () => {
    if (!lastTaskId) return;
    try {
      const response = await apiService.bruteForce.exportResults(lastTaskId);
      const payload = response.data;
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `brute_force_${lastTaskId}_${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (error: any) {
      console.error('导出爆破结果失败:', error);
      message.error(error?.message || '导出失败');
    }
  };

  const toggleService = (name: string) => {
    updateField('selectedServices',
      selectedServices.includes(name)
        ? selectedServices.filter(s => s !== name)
        : [...selectedServices, name]
    );
  };

  const capabilityTag = (svc: ServiceItem) => {
    const cap = svc.capability || 'reserved';
    const meta: Record<string, { color: string; text: string }> = {
      full: { color: 'green', text: '真' },
      partial: { color: 'orange', text: '半' },
      probe: { color: 'blue', text: '探' },
      reserved: { color: 'default', text: '待' },
    };
    const item = meta[cap] || meta.reserved;
    return <Tag color={item.color} style={{ marginInlineEnd: 0, fontSize: 10, lineHeight: '16px', paddingInline: 4 }}>{item.text}</Tag>;
  };

  const toggleAll = (checked: boolean) => {
    updateField('selectedServices', checked ? services.map(s => s.name) : []);
  };

  const allChecked = selectedServices.length === services.length;
  const indeterminate = selectedServices.length > 0 && selectedServices.length < services.length;

  const { total_alive: alive, total_crack: cracked, total_queue: total, done_queue: done, service_progress } = taskStats;
  const progress = total > 0 ? Math.round((done / total) * 100) : 0;

  const copyText = async (text: string) => {
    const ok = await copyTextToClipboard(text);
    ok ? message.success('已复制') : message.error('复制失败');
  };

  const copyCredential = (r: BruteResult) => {
    copyText(`${r.ip}:${r.port} [${r.service}] ${r.username}:${r.password}`);
  };

  const copyAllCredentials = () => {
    const text = successResults.map(r =>
      `${r.ip}:${r.port} [${r.service}] ${r.username}:${r.password}`
    ).join('\n');
    copyText(text);
  };

  const columns = [
    {
      title: 'IP', dataIndex: 'ip', key: 'ip', width: 130,
      render: (v: string) => (
        <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{v}</span>
      ),
    },
    { title: 'Port', dataIndex: 'port', key: 'port', width: 60 },
    {
      title: 'Service', dataIndex: 'service', key: 'service', width: 90,
      render: (v: string) => {
        const colorMap: Record<string, string> = {
          ssh: 'green', ftp: 'cyan', mysql: 'orange', redis: 'red',
          sqlserver: 'purple', mssql: 'purple', postgresql: 'blue', mongodb: 'volcano',
          oracle: 'geekblue', ldap: 'gold', ldaps: 'gold', telnet: 'lime',
          smtp: 'blue', pop3: 'cyan', imap: 'purple', smtp_ssl: 'blue', pop3_ssl: 'cyan', imap_ssl: 'purple',
          rdp: 'magenta', smb: 'gold', vnc: 'purple', winrm: 'geekblue', svn: 'cyan',
          dmsql: 'geekblue', memcached: 'lime', elasticsearch: 'orange',
          docker: 'geekblue', neo4j: 'green', mqtt: 'orange', rtsp: 'magenta', socks5: 'default',
          zookeeper: 'gold', activemq: 'volcano', kafka: 'purple', rabbitmq: 'green', rsync: 'cyan', snmp: 'lime',
          tomcat: 'orange', weblogic: 'red', jboss: 'volcano', webdav: 'blue', routeros: 'lime',
        };
        return <Tag color={colorMap[v?.toLowerCase()] || 'default'}>{v}</Tag>;
      },
    },
    {
      title: 'Username', dataIndex: 'username', key: 'username', width: 110, ellipsis: true,
      render: (v: string) => (
        <Tooltip title={v} placement="topLeft">
          <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{v}</span>
        </Tooltip>
      ),
    },
    {
      title: 'Password', dataIndex: 'password', key: 'password', width: 130, ellipsis: true,
      render: (v: string) => (
        <Tooltip title={v} placement="topLeft">
          <Space size={4} style={{ maxWidth: '100%', overflow: 'hidden' }}>
            <span style={{ fontFamily: 'monospace', fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'inline-block', maxWidth: 90 }}>{v}</span>
            <CopyOutlined style={{ fontSize: 11, opacity: 0.5, cursor: 'pointer', flexShrink: 0 }}
              onClick={(e) => { e.stopPropagation(); copyText(v); }} />
          </Space>
        </Tooltip>
      ),
    },
    {
      title: 'Banner', dataIndex: 'banner', key: 'banner', ellipsis: true,
      render: (v: string) => v ? (
        <Tooltip title={<pre style={{ maxWidth: 400, whiteSpace: 'pre-wrap', fontSize: 11, margin: 0 }}>{v}</pre>} placement="topLeft">
          <span style={{ fontFamily: 'monospace', fontSize: 11, color: '#52c41a', cursor: 'default' }}>{v}</span>
        </Tooltip>
      ) : <span style={{ opacity: 0.3 }}>—</span>,
    },
    {
      title: 'CmdExec', dataIndex: 'cmd_exec', key: 'cmd_exec', ellipsis: true,
      render: (v: string) => v ? (
        <Tooltip title={<pre style={{ maxWidth: 500, maxHeight: 300, overflow: 'auto', whiteSpace: 'pre-wrap', fontSize: 11, margin: 0 }}>{v}</pre>} placement="topLeft">
          <span style={{ fontFamily: 'monospace', fontSize: 11, color: '#1890ff', cursor: 'default' }}>{v}</span>
        </Tooltip>
      ) : <span style={{ opacity: 0.3 }}>—</span>,
    },
    {
      title: 'Time', dataIndex: 'time', key: 'time', width: 72,
      render: (v: string) => <span style={{ fontSize: 11, opacity: 0.6 }}>{v}</span>,
    },
    {
      title: '',  key: 'actions', width: 70, fixed: 'right' as const,
      render: (_: unknown, r: BruteResult) => (
        <Space size={4}>
          <Tooltip title="复制凭证">
            <Button size="small" type="text" icon={<CopyOutlined />} onClick={() => copyCredential(r)} />
          </Tooltip>
          <Tooltip title="详情 / 后利用">
            <Button size="small" type="text" icon={<InfoCircleOutlined />} onClick={() => openDetail(r)} />
          </Tooltip>
        </Space>
      ),
    },
  ];

  const successResults = (results ?? []).filter(r => r.success);
  const targetCount = targets
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean).length;

  return (
    <MiscResultsWorkspace
      title="密码爆破"
      meta={
        <>
          <span>服务 {selectedServices.length}</span>
          <span>目标 {targetCount}</span>
          <span>{running ? `队列 ${done}/${total}` : `结果 ${successResults.length}`}</span>
        </>
      }
      badges={
        <>
          <Tag color={running ? 'processing' : taskStatus === 'completed' ? 'success' : taskStatus === 'failed' ? 'error' : 'default'}>
            {running ? '运行中' : taskStatus === 'completed' ? '完成' : taskStatus === 'failed' ? '失败' : taskStatus === 'stopped' ? '已停止' : '待命'}
          </Tag>
          <Tag color="blue">爆破</Tag>
        </>
      }
      configTitle="爆破配置"
      configWidth={420}
      config={
      <div className="misc-config-panel brute-config-panel">
        <div className="tool-pane brute-service-pane">
          <div className="tool-pane-header">
            <div className="brute-service-row" style={{ width: '100%' }}>
              <Checkbox checked={allChecked} indeterminate={indeterminate} onChange={e => toggleAll(e.target.checked)} />
              <span className="brute-service-label" style={{ fontWeight: 600 }}>服务</span>
              <span style={{ fontSize: 12, opacity: 0.6 }}>Port</span>
            </div>
          </div>
          <div className="brute-service-list">
            {services.map(svc => {
              const svcKey = svc.name.toLowerCase();
              const sp = service_progress[svcKey];
              const isSelected = selectedServices.includes(svc.name);
              return (
                <div key={svc.name}
                  className="brute-service-item"
                  style={{
                    background: isSelected ? 'color-mix(in srgb, var(--card-bg) 78%, var(--primary) 22%)' : 'transparent',
                    borderLeft: (sp?.crack ?? 0) > 0 ? '2px solid var(--primary)' : '2px solid transparent',
                  }}
                  onClick={() => toggleService(svc.name)}>
                  <div className="brute-service-row">
                    <Checkbox checked={isSelected} onChange={() => toggleService(svc.name)} onClick={e => e.stopPropagation()} />
                    <Tooltip title={svc.note || '后端能力状态'} placement="right">
                      <span className="brute-service-label">
                        {svc.name}
                        {svc.has_dict && <span style={{ color: 'var(--primary)', fontSize: 10, marginLeft: 2 }}>●</span>}
                      </span>
                    </Tooltip>
                    {capabilityTag(svc)}
                    <InputNumber
                      size="small" min={1} max={65535}
                      value={customPorts[svc.name] ?? svc.port}
                      onChange={v => { if (v) updateField('customPorts', { ...customPorts, [svc.name]: v }); }}
                      onClick={e => e.stopPropagation()}
                      controls={false} style={{ width: 52, fontSize: 12 }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
        <div className="brute-config-section">
          <div className="brute-config-grid">
            <label>
              <span>线程</span>
              <InputNumber size="small" min={1} max={100} value={threads} onChange={v => updateField('threads', v || 10)} style={{ width: '100%' }} />
            </label>
            <label>
              <span>超时(ms)</span>
              <InputNumber size="small" min={100} max={30000} value={timeout} onChange={v => updateField('timeout', v || 3000)} style={{ width: '100%' }} />
            </label>
            <label>
              <span>Oracle监听</span>
              <Input size="small" value={oracleService} onChange={e => updateField('oracleService', e.target.value)} />
            </label>
            <label className="brute-config-wide">
              <span>成功后执行</span>
              <Input size="small" value={cmdExec} onChange={e => updateField('cmdExec', e.target.value)} placeholder="whoami / SELECT @@version" />
            </label>
            <label className="brute-config-check">
              <Checkbox checked={onlyOne} onChange={e => updateField('onlyOne', e.target.checked)}>仅破解一个账户</Checkbox>
            </label>
          </div>
        </div>
      </div>
      }
    >
      <>
        <div className="tool-pane brute-pane">
          <div className="brute-pane-shell">
          <div className="misc-primary-toolbar brute-primary-toolbar">
            <div className="misc-primary-target">
              <span className="misc-primary-label">爆破目标 · {targetCount}</span>
              <TextArea
                className="brute-target-input"
                value={targets}
                onChange={e => updateField('targets', e.target.value)}
                placeholder={'支持逗号或换行分隔：192.168.1.1 / 192.168.1.1/24 / 192.168.1.1:2222'}
                style={{ fontSize: 12 }}
                autoSize={{ minRows: 2, maxRows: 3 }}
              />
            </div>
            <div className="misc-primary-actions">
              <Button type="primary"
                icon={<ThunderboltOutlined />} onClick={handleCrack} loading={running} disabled={running}
                className="misc-action-button misc-action-button-primary misc-fileleak-button">
                开始爆破
              </Button>
              <Button danger icon={<StopOutlined />} onClick={handleStop} disabled={!running} className="misc-action-button misc-action-button-danger misc-fileleak-button">停止</Button>
              <Button size="small" icon={<ImportOutlined />} onClick={() => setImportModalOpen(true)} className="misc-action-button misc-fileleak-button">目标导入</Button>
              <Button size="small" type="primary" icon={<SettingOutlined />} onClick={() => setDictModalOpen(true)} className="misc-action-button misc-fileleak-button">字典配置</Button>
              <Button icon={<ExportOutlined />} onClick={handleExport} disabled={!lastTaskId} className="misc-action-button misc-fileleak-button">导出</Button>
              <MiscConfigButton />
              {successResults.length > 0 && (
                <Button size="small" icon={<CopyOutlined />} onClick={copyAllCredentials} className="misc-action-button misc-fileleak-button">
                  批量复制 ({successResults.length})
                </Button>
              )}
              <span className="misc-primary-hint">服务 {selectedServices.length} · 线程 {threads} · 超时 {timeout}ms</span>
            </div>
          </div>
          {/* 结果表格 */}
          <div className="brute-results-pane">
            <YokanVirtualTable
              dataSource={successResults}
              columns={columns}
              rowKey="id"
              size="small"
              className="yokan-flex-table"
              tableLayout="fixed"
              pagination={false}
              virtualThreshold={30}
              locale={{ emptyText: <div className="tool-empty-state">暂无结果</div> }}
            />
          </div>

          {/* 底部状态栏 */}
          <div className="brute-status-strip">
            <div className="app-stat-strip">
              <div className="app-stat-chip"><span>服务存活</span><strong>{alive}</strong></div>
              <div className="app-stat-chip"><span>破解成功</span><strong>{cracked}</strong></div>
              <div className="app-stat-chip"><span>检测队列</span><strong>{done}/{total}</strong></div>
              <div className="app-stat-chip"><span>用时</span><strong>{elapsed}s</strong></div>
            {taskStatus !== 'idle' && taskStatus !== 'running' && (
                <div className="app-stat-chip"><span>状态</span><strong>{taskStatus}</strong></div>
            )}
            {/* 各服务进度 */}
            {Object.entries(service_progress).filter(([, sp]) => sp.total > 0).map(([svcName, sp]) => (
                <div key={svcName} className="app-stat-chip">
                  <span style={{ textTransform: 'uppercase' }}>{svcName}</span>
                  <strong>{sp.done}/{sp.total}</strong>
                  {(sp.alive ?? 0) > 0 && <span style={{ color: 'var(--primary)' }}>↑{sp.alive}</span>}
                  {(sp.crack ?? 0) > 0 && <span style={{ color: '#faad14' }}>★{sp.crack}</span>}
                </div>
            ))}
            </div>
          </div>
        </div>
        </div>

        {/* 目标导入弹窗 */}
        <Modal title="目标导入" open={importModalOpen} onCancel={() => setImportModalOpen(false)}
          onOk={() => setImportModalOpen(false)} okText="确认">
          <TextArea rows={8} value={targets} onChange={e => updateField('targets', e.target.value)}
            placeholder={'每行一个目标，支持:\n192.168.1.1\n192.168.1.1/24\n192.168.1.1:2222'} />
        </Modal>

        {/* 字典配置弹窗 */}
        <Modal title="字典配置" open={dictModalOpen}
          onCancel={() => { setDictModalOpen(false); setDictService(''); }}
          footer={null} width={820}>
          <div className="brute-dict-layout">
            {/* 左侧服务列表 */}
            <div className="brute-dict-sidebar">
              {services.map(svc => (
                <div key={svc.name}
                  onClick={() => loadServiceDict(svc.name)}
                  className="brute-dict-service"
                  style={{
                    background: dictService === svc.name ? 'color-mix(in srgb, var(--card-bg) 78%, var(--primary) 22%)' : 'transparent',
                    borderLeft: dictService === svc.name ? '2px solid var(--primary)' : '2px solid transparent',
                  }}>
                  <span style={{ flex: 1 }}>{svc.name}</span>
                  {svc.has_dict
                    ? <span style={{ color: 'var(--primary)', fontSize: 10 }}>●</span>
                    : <span style={{ color: '#555', fontSize: 10 }}>○</span>}
                </div>
              ))}
            </div>

            {/* 右侧编辑区 */}
            <div className="brute-dict-editor">
              {!dictService ? (
                <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', opacity: 0.4, fontSize: 14 }}>
                  ← 选择左侧服务进行字典编辑
                </div>
              ) : dictLoading ? (
                <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', opacity: 0.5, fontSize: 14 }}>
                  加载中...
                </div>
              ) : (
                <>
                  <div className="brute-dict-editor-head">
                    <span style={{ fontSize: 13, fontWeight: 600 }}>{dictService} 字典</span>
                    <span style={{ fontSize: 12, opacity: 0.5 }}>
                      用户名 {dictUserContent.split('\n').filter(Boolean).length} 条 / 密码 {dictPassContent.split('\n').filter(Boolean).length} 条
                    </span>
                  </div>
                  <div className="brute-dict-editor-panels">
                    <div className="brute-dict-panel">
                      <div style={{ fontSize: 12, opacity: 0.6 }}>用户名字典</div>
                      <TextArea
                        className="tool-stretch-textarea"
                        style={{ fontFamily: 'monospace', fontSize: 12 }}
                        value={dictUserContent}
                        onChange={e => setDictUserContent(e.target.value)}
                        placeholder={'root\nadmin\ntest'}
                      />
                    </div>
                    <div className="brute-dict-panel">
                      <div style={{ fontSize: 12, opacity: 0.6 }}>密码字典</div>
                      <TextArea
                        className="tool-stretch-textarea"
                        style={{ fontFamily: 'monospace', fontSize: 12 }}
                        value={dictPassContent}
                        onChange={e => setDictPassContent(e.target.value)}
                        placeholder={'123456\npassword\nadmin'}
                      />
                    </div>
                  </div>
                  <div className="tool-inline-actions" style={{ justifyContent: 'flex-end' }}>
                    <Button type="primary" loading={dictSaving} onClick={saveServiceDict}>
                      保存
                    </Button>
                  </div>
                </>
              )}
            </div>
          </div>
        </Modal>

        {/* 详情 / 后利用 Drawer */}
        <Drawer
          title={detailRecord ? `${detailRecord.ip}:${detailRecord.port} [${detailRecord.service}]` : '详情'}
          open={!!detailRecord}
          onClose={() => setDetailRecord(null)}
          width={560}
          styles={{ body: { padding: '12px 16px', display: 'flex', flexDirection: 'column', height: '100%' } }}
          extra={
            detailRecord && (
              <Button size="small" icon={<CopyOutlined />} onClick={() => copyCredential(detailRecord)}>
                复制凭证
              </Button>
            )
          }
        >
          {detailRecord && (() => {
            const svcKey = detailRecord.service.toLowerCase();
            const hints = SERVICE_CMD_HINTS[svcKey] || SERVICE_CMD_HINTS['ssh'];
            return (
              <div className="brute-terminal-wrapper">

                {/* 凭证信息 */}
                <div className="brute-terminal-credential">
                  <span className="brute-credential-code" style={{
                    fontFamily: 'Monaco, Consolas, monospace', fontSize: 13,
                    padding: '2px 8px', borderRadius: 4,
                  }}>
                    {detailRecord.username}:{detailRecord.password}
                  </span>
                  <Tooltip title="复制凭证">
                    <CopyOutlined
                      style={{ fontSize: 12, cursor: 'pointer', opacity: 0.6 }}
                      onClick={() => copyText(`${detailRecord.username}:${detailRecord.password}`)}
                    />
                  </Tooltip>
                  <span style={{ fontSize: 11, opacity: 0.5 }}>
                    {detailRecord.ip}:{detailRecord.port} · {detailRecord.service}
                  </span>
                </div>

                {/* 快捷命令提示 */}
                <div>
                  <div style={{ fontSize: 11, opacity: 0.5, marginBottom: 4 }}>常用命令</div>
                  <div className="brute-terminal-command-list">
                    {hints.map(h => (
                      <Tag
                        key={h}
                        style={{ cursor: 'pointer', fontSize: 11, margin: 0, fontFamily: 'monospace' }}
                        onClick={() => execTermCmd(h)}
                      >
                        {h}
                      </Tag>
                    ))}
                  </div>
                </div>

                {/* 终端输出区 */}
                <div
                  ref={termOutputRef}
                  className="app-terminal-box brute-terminal-container"
                  style={{
                    fontFamily: 'Monaco, Consolas, monospace', fontSize: 12,
                  }}
                >
                  {termHistory.length === 0 && (
                    <div className="brute-terminal-hint" style={{ padding: '4px 0' }}>
                      # 点击上方快捷命令或在下方输入框执行命令
                    </div>
                  )}
                  {termHistory.map((item, i) => (
                    <div key={i} style={{ marginBottom: 8 }}>
                      <div className="brute-terminal-cmd">
                        <span className="brute-terminal-timestamp" style={{ fontSize: 10, marginRight: 6 }}>{item.ts}</span>
                        {'$ '}{item.cmd}
                      </div>
                      <div
                        className={`brute-terminal-output ${
                          item.output.includes('执行失败') || item.output.includes('错误')
                            ? 'terminal-output-error'
                            : item.output === '(无输出)'
                            ? 'terminal-output-empty'
                            : item.cmd.startsWith('#')
                            ? 'terminal-output-success'
                            : ''
                        }`}
                        style={{
                          margin: '2px 0 0 0',
                          padding: 0,
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-all',
                          fontSize: 12,
                          fontFamily: 'Monaco, Consolas, monospace',
                        }}
                      >
                        {item.output}
                      </div>
                    </div>
                  ))}
                  {termLoading && (
                    <div className="brute-terminal-hint">executing...</div>
                  )}
                </div>

                {/* 命令输入行 */}
                <div className="brute-terminal-actions">
                  <Input
                    value={termInput}
                    onChange={e => setTermInput(e.target.value)}
                    onPressEnter={() => execTermCmd()}
                    placeholder={`输入命令（${detailRecord.service}）...`}
                    size="small"
                    disabled={termLoading}
                    className="brute-terminal-input"
                    style={{ fontFamily: 'monospace', fontSize: 12 }}
                    prefix={<span className="brute-terminal-prompt" style={{ marginRight: 2 }}>$</span>}
                  />
                  <Button
                    size="small" type="primary"
                    loading={termLoading}
                    onClick={() => execTermCmd()}
                    style={{ background: isDark ? '#238636' : '#1a7f37', borderColor: isDark ? '#238636' : '#1a7f37' }}
                  >
                    执行
                  </Button>
                  <Button
                    size="small"
                    onClick={() => setTermHistory([])}
                    style={{ opacity: 0.6 }}
                  >
                    清空
                  </Button>
                </div>
              </div>
            );
          })()}
        </Drawer>
      </>
    </MiscResultsWorkspace>
  );
}
