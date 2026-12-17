import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

const ROOT = process.env.YOKAN_FRONTEND_ROOT || new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const FRONTEND = process.env.FRONTEND_URL || 'http://127.0.0.1:3159';
const PORT = Number(new URL(FRONTEND).port || 3159);
const DEBUG_PORT = Number(process.env.CDP_PORT || 9339);
const CHROME = process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const OUT_DIR = process.env.AUDIT_OUT || '/tmp/yokan_frontend_audit';
const MAX_PER_ROUTE = Number(process.env.MAX_PER_ROUTE || 36);
const ROUTE_TIMEOUT_MS = Number(process.env.ROUTE_TIMEOUT_MS || 45000);
const NAVIGATION_TIMEOUT_MS = Number(process.env.NAVIGATION_TIMEOUT_MS || 45000);
const CLICK_SETTLE_MS = Number(process.env.CLICK_SETTLE_MS || 350);
const LONG_TASK_THRESHOLD_MS = Number(process.env.LONG_TASK_THRESHOLD_MS || 250);
const RAF_DELAY_THRESHOLD_MS = Number(process.env.RAF_DELAY_THRESHOLD_MS || 250);
const AUDIT_FAIL_ON_BAD = process.env.AUDIT_FAIL_ON_BAD !== '0';
const AUDIT_FAIL_ON_PERF = process.env.AUDIT_FAIL_ON_PERF !== '0';
const START_SERVER = process.env.START_SERVER !== '0';

const defaultRoutes = [
  '/', '/login', '/dashboard', '/ai', '/ai-pentest', '/assets', '/file-leak', '/fingerprints', '/info-gathering',
  '/misc-tools', '/misc-tools/app-collector', '/misc-tools/brute-force', '/misc-tools/file-leak', '/misc-tools/github-leak',
  '/misc-tools/host-collision', '/misc-tools/icp-query', '/misc-tools/port-scan', '/misc-tools/regex-extract',
  '/misc-tools/single-target', '/misc-tools/subdomain-query', '/misc-tools/subsidiary-query', '/misc-tools/swagger',
  '/misc-tools/text-compare', '/misc-tools/text-dedup', '/projects', '/search-engines', '/tools', '/tools/debug',
  '/vulnerabilities', '/worker-logs'
];
const routes = (process.env.ROUTES ? process.env.ROUTES.split(',').map(x => x.trim()).filter(Boolean) : defaultRoutes);

mkdirSync(OUT_DIR, { recursive: true });

const children = [];
const cleanup = () => {
  for (const child of children.reverse()) {
    try { child.kill('SIGTERM'); } catch {}
  }
};
process.on('exit', cleanup);
process.on('SIGINT', () => process.exit(130));
process.on('SIGTERM', () => process.exit(143));

function spawnLogged(name, cmd, args, opts) {
  const child = spawn(cmd, args, opts);
  children.push(child);
  child.stdout?.on('data', d => process.stdout.write(`[${name}] ${d}`));
  child.stderr?.on('data', d => process.stderr.write(`[${name}:err] ${d}`));
  return child;
}

async function waitForUrl(url, timeoutMs = 90000) {
  const started = Date.now();
  while (Date.now() - started <= timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return true;
    } catch {}
    await sleep(500);
  }
  throw new Error(`timeout waiting for ${url}`);
}

if (START_SERVER) {
  spawnLogged('next', 'npx', ['next', 'dev', '-H', '127.0.0.1', '-p', String(PORT)], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, NODE_NO_WARNINGS: '1', NODE_OPTIONS: '--no-deprecation' },
  });
  await waitForUrl(FRONTEND);
}

if (!existsSync(CHROME)) {
  throw new Error(`Chrome not found: ${CHROME}`);
}
spawnLogged('chrome', CHROME, [
  '--headless=new',
  `--remote-debugging-port=${DEBUG_PORT}`,
  `--user-data-dir=/tmp/yokan-audit-chrome-${Date.now()}`,
  '--disable-gpu',
  '--no-first-run',
  '--no-default-browser-check',
  '--disable-dev-shm-usage',
  '--window-size=1680,1050',
  'about:blank',
], { stdio: ['ignore', 'ignore', 'ignore'] });
await waitForUrl(`http://127.0.0.1:${DEBUG_PORT}/json/version`, 30000);

const newTarget = await fetch(`http://127.0.0.1:${DEBUG_PORT}/json/new?about:blank`, { method: 'PUT' }).then(r => r.json());
const ws = new WebSocket(newTarget.webSocketDebuggerUrl);
await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });

let seq = 1;
const pending = new Map();
let pageConsole = [];
let pageExceptions = [];
let pageReqFailures = [];
let fetchInFlight = 0;

function send(method, params = {}, timeoutMs = 12000) {
  const id = seq++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }
    }, timeoutMs);
    pending.set(id, { resolve, reject, method, timer });
  });
}

function b64Json(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64');
}

function nowIso() { return new Date().toISOString(); }

function parseBody(postData = '') {
  try { return JSON.parse(postData || '{}'); } catch { return {}; }
}

function makeApiResponse(url, method, postData = '') {
  const u = new URL(url);
  const path = u.pathname;
  const query = Object.fromEntries(u.searchParams.entries());
  const body = parseBody(postData);
  const taskId = body.task_id || query.task_id || 'audit-task-1';
  const success = (data = {}, extra = {}) => ({ success: true, code: 200, message: 'success', data, ...extra });
  const list = (items = []) => success({ items, results: items, total: items.length }, { items, results: items, total: items.length });

  if (method === 'OPTIONS') return {};
  if (path.endsWith('/auth/login')) return success({ token: 'audit-token', user: { id: 1, username: 'admin', role: 'admin' } }, { token: 'audit-token', user: { id: 1, username: 'admin', role: 'admin' } });
  if (path.endsWith('/auth/me')) return success({ id: 1, username: 'admin', role: 'admin' }, { user: { id: 1, username: 'admin', role: 'admin' } });
  if (path.includes('/proxy-pool/config')) {
    return success({
      enabled: false,
      strategy: 'round_robin',
      rotation_interval_seconds: 60,
      healthcheck_url: 'https://www.baidu.com',
      timeout_ms: 5000,
      apply_to: {
        third_party_api: true,
        target_probe: true,
        fingerprint: true,
        file_leak: true,
        subdomain: true,
        icp: true,
      },
      proxies: [],
    });
  }
  if (path.includes('/proxy-pool/')) return success({ proxies: [] }, { summary: { total: 0, enabled: 0, alive: 0, dead: 0, unknown: 0 } });

  if (path.includes('/config') || path.includes('/settings')) {
    return success({
      github: { token: '' }, misc_tools: {}, port_scan: {}, tianyancha_configured: false, aiqicha_configured: false, riskbird_configured: false,
      tianyancha: { token: '', base_url: '' }, aiqicha: { token: '', base_url: '' }, fengbird: { token: '', cookie: '', base_url: '' },
    });
  }

  if (/\/tasks\/[^/]+\/status$/.test(path)) return success({ task_id: taskId, status: 'completed', progress: 100, message: 'audit completed', partial_results: [], partial_total: 0, event_total: 0, metrics: {} }, { task_id: taskId, status: 'completed', progress: 100 });
  if (/\/tasks\/[^/]+\/runtime$/.test(path)) return success({ task_id: taskId, status: 'completed', progress: 100, events: [], event_total: 0, metrics: {} }, { task_id: taskId, status: 'completed', progress: 100, events: [] });
  if (/\/tasks\/[^/]+\/result$/.test(path)) return success({ domains: [], results: [], records: [], total: 0, duration: '0s', subsidiaries: [], controlled_subsidiaries: [] }, { results: [] });

  if (path.includes('/port-scanner/tasks/') && path.endsWith('/results')) return success({ results: [{ ip: '127.0.0.1', port: 80, status: 'open', service: 'HTTP', protocol: 'tcp', latency: 1 }], total_results: 1, next_since: 1, scanned_ports: 1, total_ports: 1, stats: {} }, { task_id: taskId, status: 'completed', progress: 100, results: [{ ip: '127.0.0.1', port: 80, status: 'open', service: 'HTTP' }] });
  if (path.includes('/file-leak/tasks/') && path.endsWith('/results')) return { code: 200, message: 'success', data: { results: [], count: 0, total_count: 0, next_id: 0, next_since: Date.now(), has_more: false, task_status: 'completed' } };
  if (path.includes('/file-leak/tasks/') && path.endsWith('/routes')) return { code: 200, message: 'success', data: { routes: [{ path: '/api/audit', source: 'audit' }] } };
  if (path.includes('/file-leak/tasks/') && path.endsWith('/sensitive-info')) return { code: 200, message: 'success', data: { results: [], stats: {} } };
  if (path.includes('/file-leak') && (path.endsWith('/start') || path.endsWith('/scan'))) return { code: 200, message: 'success', data: { task_id: 1, id: 1, status: 'running' }, task_id: 1 };
  if (path.includes('/file-leak') && (path.endsWith('/tasks') || path.endsWith('/history'))) return { code: 200, message: 'success', data: { tasks: [{ id: 1, target: 'https://example.com', status: 'completed', progress: 100, total_results: 0, created_at: nowIso() }] } };
  if (path.includes('/file-leak') && (path.endsWith('/replay') || path.endsWith('/fuzz') || path.endsWith('/ai-fuzz'))) return { code: 200, message: 'success', data: { parsed_url: 'https://example.com/audit', request_raw: 'GET /audit HTTP/1.1\nHost: example.com\n\n', response_raw: 'HTTP/1.1 200 OK\n\nOK', status_code: 200, duration_ms: 12, truncated: false, results: [] } };

  if (path.includes('/github-leak/tasks') && path.endsWith('/results')) return { total: 0, page: 1, page_size: 500, results: [] };
  if (path.includes('/github-leak/tasks/')) return { id: 1, name: 'audit', status: 'completed', progress: 100, total_results: 0, created_at: nowIso() };
  if (path.endsWith('/github-leak/tasks')) return { tasks: [{ id: 1, name: 'audit', status: 'completed', progress: 100, total_results: 0, created_at: nowIso() }] };

  if (path.includes('/app-collector/tasks/') && path.endsWith('/results')) return success({ task_id: taskId, status: 'completed', progress: 100, results: [], wx_app_results: [], items: [], totals: { all: 0 }, keyword: 'audit' }, { task_id: taskId, status: 'completed', progress: 100, results: [] });
  if (path.endsWith('/app-collector/sources')) return success({ sources: [{ key: 'xiaolanben', name: '工信部ICP备案', description: '', need_config: false }], product_types: [{ key: 'app', name: 'APP' }, { key: 'miniapp', name: '小程序' }, { key: 'quickapp', name: '快应用' }] }, { sources: [{ key: 'xiaolanben', name: '工信部ICP备案', description: '', need_config: false }], product_types: [{ key: 'app', name: 'APP' }] });

  if (path.includes('/brute-force/tasks/')) return success({ id: taskId, status: 'completed', results: [], total_alive: 0, total_crack: 0, total_queue: 1, done_queue: 1, total_results: 0, start_time: nowIso(), service_progress: {} }, { task: { id: taskId, status: 'completed', results: [], total_alive: 0, total_crack: 0, total_queue: 1, done_queue: 1, total_results: 0, service_progress: {} } });
  if (path.endsWith('/brute-force/services')) return success({ services: [{ key: 'ssh', name: 'SSH', default_port: 22 }] }, { services: [{ key: 'ssh', name: 'SSH', default_port: 22 }] });
  if (path.includes('/brute-force/dict')) return success({ user_content: 'admin', pass_content: 'admin' }, { user_content: 'admin', pass_content: 'admin' });

  if (path.includes('/swagger') && path.endsWith('/collections')) return success({ collections: [{ id: 1, title: 'audit', source_url: 'https://example.com/swagger.json', base_url: 'https://example.com', version: '1.0', total_endpoints: 1, created_at: nowIso() }] }, { collections: [{ id: 1, title: 'audit', source_url: 'https://example.com/swagger.json', base_url: 'https://example.com', version: '1.0', total_endpoints: 1 }] });
  if (path.includes('/swagger') && path.includes('/endpoints')) return success({ endpoints: [{ id: 1, collection_id: 1, path: '/api/audit', method: 'GET', summary: 'audit', tested: false, remark: '', parameters: [], last_status: 0, last_latency_ms: 0, last_response_length: 0, full_url: 'https://example.com/api/audit' }] }, { endpoints: [{ id: 1, collection_id: 1, path: '/api/audit', method: 'GET', summary: 'audit', tested: false, parameters: [], full_url: 'https://example.com/api/audit' }] });

  if (path.includes('/fingerprint')) {
    if (path.includes('/rules') || path.includes('/list')) return success({ rules: [{ id: 1, name: 'Nacos', category: 'Web', confidence: 0.8, rules: [] }], items: [{ id: 1, name: 'Nacos', category: 'Web' }], total: 1 }, { rules: [{ id: 1, name: 'Nacos', category: 'Web' }], items: [{ id: 1, name: 'Nacos' }], total: 1 });
    return list([]);
  }
  if (path.includes('/poc') || path.includes('/vulnerab')) {
    if (path.includes('/duplicate')) return success({ duplicates: [], duplicate_groups: [], total_groups: 0, total_duplicates: 0, scanned: 0 }, { duplicates: [], duplicate_groups: [] });
    return success({ items: [{ id: 1, name: 'Nacos audit POC', template_id: 'audit-nacos', severity: 'medium', tags: 'nacos' }], pocs: [{ id: 1, name: 'Nacos audit POC', template_id: 'audit-nacos', severity: 'medium' }], results: [], total: 1 }, { items: [{ id: 1, name: 'Nacos audit POC' }], pocs: [{ id: 1, name: 'Nacos audit POC' }], results: [], total: 1 });
  }

  if (path.includes('/assets')) return success({ assets: [{ id: 1, domain: 'example.com', ip: '127.0.0.1', port: 80, service: 'HTTP', status: 'active' }], items: [{ id: 1, domain: 'example.com' }], total: 1 }, { assets: [{ id: 1, domain: 'example.com' }], items: [{ id: 1, domain: 'example.com' }], total: 1 });
  if (path.includes('/projects')) return success({ projects: [{ id: 1, name: 'audit project', description: 'audit', target: 'https://example.com', created_at: nowIso() }], items: [{ id: 1, name: 'audit project' }], total: 1 }, { projects: [{ id: 1, name: 'audit project' }], items: [{ id: 1, name: 'audit project' }], total: 1 });
  if (path.includes('/worker') || path.includes('/logs')) return success({ logs: [], workers: [], items: [], total: 0 }, { logs: [], workers: [], total: 0 });
  if (path.includes('/info-gathering')) return success({ task_id: taskId, status: 'completed', progress: 100, results: [], items: [] }, { task_id: taskId, status: 'completed', progress: 100, results: [] });
  if (path.includes('/subdomain') || path.includes('/subsidiary') || path.includes('/icp') || path.includes('/single-target')) return success({ task_id: taskId, status: 'completed', domains: [], results: [], items: [], total: 0 }, { task_id: taskId, status: 'completed', domains: [], results: [], total: 0 });

  if (path.endsWith('/scan') || path.endsWith('/collect') || path.endsWith('/query') || path.endsWith('/execute') || path.endsWith('/import') || path.endsWith('/test') || path.endsWith('/submit') || path.endsWith('/start')) {
    return success({ task_id: taskId, id: taskId, status: 'pending', results: [], items: [] }, { task_id: taskId, status: 'pending' });
  }
  if (method === 'GET') return list([]);
  return success({ task_id: taskId, status: 'completed', results: [], items: [] });
}

ws.onmessage = async (event) => {
  const msg = JSON.parse(event.data);
  if (msg.id && pending.has(msg.id)) {
    const p = pending.get(msg.id);
    pending.delete(msg.id);
    clearTimeout(p.timer);
    msg.error ? p.reject(new Error(`${p.method}: ${JSON.stringify(msg.error)}`)) : p.resolve(msg.result);
    return;
  }

  if (msg.method === 'Runtime.consoleAPICalled') {
    const text = (msg.params.args || []).map(a => a.value ?? a.description ?? '').join(' ');
    const type = msg.params.type;
    if (['error', 'warning', 'assert'].includes(type)) {
      if (!/Download the React DevTools|React does not recognize|antd v5 support React is 16/.test(text)) {
        pageConsole.push({ type, text: text.slice(0, 800) });
      }
    }
  }
  if (msg.method === 'Runtime.exceptionThrown') {
    pageExceptions.push({
      text: msg.params.exceptionDetails?.text,
      exception: String(msg.params.exceptionDetails?.exception?.description || '').slice(0, 1600),
      url: msg.params.exceptionDetails?.url,
      line: msg.params.exceptionDetails?.lineNumber,
      column: msg.params.exceptionDetails?.columnNumber,
    });
  }
  if (msg.method === 'Network.loadingFailed' && !String(msg.params.errorText || '').includes('net::ERR_ABORTED')) {
    pageReqFailures.push({ requestId: msg.params.requestId, error: msg.params.errorText });
  }
  if (msg.method === 'Fetch.requestPaused') {
    const { requestId, request } = msg.params;
    fetchInFlight++;
    try {
      const url = request.url;
      if (url.includes('/api/v1/') || url.includes(':8692/') || url.includes('/api/subsidiary/config')) {
        const payload = makeApiResponse(url, request.method, request.postData || '');
        await send('Fetch.fulfillRequest', {
          requestId,
          responseCode: 200,
          responseHeaders: [
            { name: 'Content-Type', value: 'application/json; charset=utf-8' },
            { name: 'Access-Control-Allow-Origin', value: '*' },
            { name: 'Access-Control-Allow-Headers', value: '*' },
            { name: 'Access-Control-Allow-Methods', value: 'GET,POST,PUT,PATCH,DELETE,OPTIONS' },
          ],
          body: b64Json(payload),
        }, 8000);
      } else {
        await send('Fetch.continueRequest', { requestId }, 8000);
      }
    } catch {
      try { await send('Fetch.continueRequest', { requestId }, 8000); } catch {}
    } finally {
      fetchInFlight--;
    }
  }
};

await send('Page.enable');
await send('Runtime.enable');
await send('Network.enable');
await send('Log.enable');
await send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
await send('Page.addScriptToEvaluateOnNewDocument', { source: `
  localStorage.setItem('token','audit-token');
  localStorage.setItem('yokan_user_info', JSON.stringify({id:1, username:'admin', role:'admin'}));
  document.cookie = 'token=audit-token; path=/';
  window.__YOKAN_AUDIT__ = true;
  window.__YOKAN_AUDIT_ALERTS__ = [];
  window.__YOKAN_AUDIT_PERF__ = window.__YOKAN_AUDIT_PERF__ || {};
  (() => {
    const perf = window.__YOKAN_AUDIT_PERF__;
    const reset = () => {
      perf.startedAt = performance.now();
      perf.lastBeat = performance.now();
      perf.lastPulse = performance.now();
      perf.longTasks = [];
      perf.rafDelays = [];
      perf.memorySamples = [];
      perf.maxLongTask = 0;
      perf.maxRafDelay = 0;
      perf.maxHeapBytes = 0;
      perf.observerError = '';
    };
    window.__YOKAN_AUDIT_RESET_PERF__ = reset;
    reset();

    if (!perf.rafStarted) {
      perf.rafStarted = true;
      let lastFrame = performance.now();
      const tick = (now) => {
        const delay = Math.max(0, now - lastFrame - 16.7);
        perf.lastBeat = now;
        if (delay >= 50) {
          const rounded = Math.round(delay);
          perf.rafDelays.push({ at: Math.round(now), delay: rounded });
          if (perf.rafDelays.length > 240) perf.rafDelays.shift();
          perf.maxRafDelay = Math.max(perf.maxRafDelay || 0, rounded);
        }
        lastFrame = now;
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }

    if (!perf.longTaskObserverStarted && 'PerformanceObserver' in window) {
      perf.longTaskObserverStarted = true;
      try {
        const observer = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            const duration = Math.round(entry.duration || 0);
            perf.longTasks.push({
              at: Math.round(entry.startTime || performance.now()),
              duration,
              name: String(entry.name || ''),
            });
            if (perf.longTasks.length > 240) perf.longTasks.shift();
            perf.maxLongTask = Math.max(perf.maxLongTask || 0, duration);
          }
        });
        observer.observe({ type: 'longtask', buffered: true });
      } catch (e) {
        perf.observerError = String(e?.message || e);
      }
    }

    if (!perf.memorySamplerStarted) {
      perf.memorySamplerStarted = true;
      setInterval(() => {
        perf.lastPulse = performance.now();
        const memory = performance.memory;
        if (!memory) return;
        const used = Number(memory.usedJSHeapSize || 0);
        perf.maxHeapBytes = Math.max(perf.maxHeapBytes || 0, used);
        perf.memorySamples.push({
          at: Math.round(performance.now()),
          used,
          total: Number(memory.totalJSHeapSize || 0),
          limit: Number(memory.jsHeapSizeLimit || 0),
        });
        if (perf.memorySamples.length > 120) perf.memorySamples.shift();
      }, 1000);
    }
  })();
  window.alert = (message) => { window.__YOKAN_AUDIT_ALERTS__.push({ type: 'alert', message: String(message || '') }); };
  window.confirm = (message) => { window.__YOKAN_AUDIT_ALERTS__.push({ type: 'confirm', message: String(message || '') }); return false; };
  window.prompt = (message, value = '') => { window.__YOKAN_AUDIT_ALERTS__.push({ type: 'prompt', message: String(message || '') }); return value; };
`});

async function evalJS(expression, awaitPromise = false, timeoutMs = 10000) {
  const res = await send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true, userGesture: true }, timeoutMs);
  if (res.exceptionDetails) throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
  return res.result.value;
}

async function waitReady(timeoutMs = 18000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const ready = await evalJS(`document.readyState === 'complete' || document.readyState === 'interactive'`).catch(() => false);
    const rootText = await evalJS(`document.body ? document.body.innerText.length : 0`).catch(() => 0);
    const loading = await evalJS(`!!document.querySelector('[data-nextjs-toast]')`).catch(() => false);
    if (ready && rootText > 0 && !loading) return true;
    await sleep(250);
  }
  return false;
}

const preparePage = `(() => {
  try { localStorage.setItem('token','audit-token'); localStorage.setItem('yokan_user_info', JSON.stringify({id:1, username:'admin', role:'admin'})); document.cookie = 'token=audit-token; path=/'; } catch {}
  const sample = (el) => {
    const p = ((el.placeholder || '') + ' ' + (el.name || '') + ' ' + (el.getAttribute('aria-label') || '') + ' ' + (el.id || '')).toLowerCase();
    if (el.type === 'password') return 'admin';
    if (p.includes('账号') || p.includes('user') || p.includes('用户名')) return 'admin';
    if (p.includes('密码') || p.includes('password')) return 'admin';
    if (p.includes('url') || p.includes('http') || p.includes('目标') || p.includes('target')) return 'https://example.com';
    if (p.includes('domain') || p.includes('域名')) return 'example.com';
    if (p.includes('公司') || p.includes('关键词') || p.includes('keyword') || p.includes('搜索')) return '测试公司';
    if (p.includes('ip')) return '127.0.0.1';
    if (p.includes('host')) return 'example.com';
    if (p.includes('端口') || p.includes('port')) return '80';
    if (p.includes('正则') || p.includes('regex')) return '\\b\\d+\\b';
    if (p.includes('yaml') || p.includes('yml')) return 'id: audit\\ninfo:\\n  name: audit\\n  severity: info\\nrequests: []';
    return 'audit';
  };
  const setVal = (el, value) => {
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    desc?.set?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  document.querySelectorAll('input:not([disabled]), textarea:not([disabled])').forEach(el => {
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (['checkbox','radio','file','hidden','range','color'].includes(type)) return;
    if (!el.value) setVal(el, sample(el));
  });
  return true;
})()`;

const collectButtons = `(() => {
  const isVisible = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && s.visibility !== 'hidden' && s.display !== 'none' && !el.disabled && el.getAttribute('aria-disabled') !== 'true';
  };
  const label = (el) => (el.innerText || el.textContent || el.getAttribute('aria-label') || el.getAttribute('title') || el.value || '').trim().replace(/\s+/g,' ');
  const role = (el) => {
    if (el.closest('.ant-layout-sider, .app-shell-sider, .app-sidebar, [data-app-sidebar]')) return 'nav';
    if (el.closest('.ant-modal, .ant-drawer, .ant-popover, .ant-dropdown')) return 'overlay';
    if (el.closest('header, .app-topbar')) return 'chrome';
    return 'content';
  };
  const nodes = [...document.querySelectorAll('button, a.ant-btn[href], [role="button"], .ant-select-selector, input[type="checkbox"], input[type="radio"]')]
    .filter(isVisible)
    .filter(el => !el.closest('[data-audit-ignore]'));
  let n = 0;
  return nodes.map((el) => {
    const id = 'audit-' + (++n) + '-' + Math.random().toString(36).slice(2);
    el.setAttribute('data-audit-id', id);
    const r = el.getBoundingClientRect();
    const item = { id, tag: el.tagName, text: label(el).slice(0,120), role: role(el), href: el.getAttribute('href') || '', cls: String(el.className || '').slice(0,120), x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) };
    item.signature = [item.role, item.tag, item.text || item.cls, item.href, Math.round(item.x / 8), Math.round(item.y / 8)].join('|');
    return item;
  });
})()`;

function unsafeLabel(text, route) {
  const t = text || '';
  if (/删除|移除|清空|退出|登出|注销|停止|批量删除|隐藏|重置|取消任务|确认删除|覆盖导入|替换|Drop|Delete|Logout/i.test(t)) return true;
  if (/返回|回到|工具箱|回首页|Back/i.test(t)) return true;
  if (route === '/file-leak' && /历史|路由|敏感信息|AI Fuzz|批量|导出|下载|重发包|Fuzz/i.test(t)) return true;
  if (/导入|上传/.test(t)) return true;
  return false;
}

function shouldSkip(b, route) {
  if (b.role === 'nav') return 'nav';
  if (b.role === 'chrome') return 'app-chrome';
  if (unsafeLabel(b.text, route)) return 'unsafe-or-heavy';
  if (b.tag === 'A' && b.href && b.href.startsWith('/') && b.href !== route) return 'route-link';
  if (b.href && !b.href.startsWith('#') && !b.href.startsWith('/') && !b.href.startsWith(FRONTEND)) return 'external-link';
  if (/\.zip|\.yaml|\.yml|\.json|download/i.test(b.href)) return 'download-link';
  return '';
}

async function clickAuditId(id) {
  return evalJS(`(() => {
    const el = document.querySelector('[data-audit-id="${id}"]');
    if (!el) return { ok:false, reason:'missing' };
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') return { ok:false, reason:'disabled' };
    el.scrollIntoView({block:'center', inline:'center'});
    const r = el.getBoundingClientRect();
    const opt = {bubbles:true, cancelable:true, view:window, clientX:r.left+r.width/2, clientY:r.top+r.height/2, buttons:1};
    el.dispatchEvent(new PointerEvent('pointerover', opt));
    el.dispatchEvent(new MouseEvent('mouseover', opt));
    el.dispatchEvent(new PointerEvent('pointerdown', opt));
    el.dispatchEvent(new MouseEvent('mousedown', opt));
    el.dispatchEvent(new PointerEvent('pointerup', {...opt, buttons:0}));
    el.dispatchEvent(new MouseEvent('mouseup', {...opt, buttons:0}));
    el.click();
    return { ok:true, text:(el.innerText||el.textContent||el.getAttribute('aria-label')||el.getAttribute('title')||el.value||'').trim().slice(0,100) };
  })()`, false, 12000);
}

async function closeOverlays() {
  await evalJS(`(() => {
    const labels = ['取消','关闭','Close','Cancel','否','知道了'];
    for (const btn of [...document.querySelectorAll('.ant-modal button, .ant-drawer button, .ant-popover button, .ant-message-notice button')]) {
      const t=(btn.innerText||btn.textContent||btn.getAttribute('aria-label')||'').trim();
      if (labels.some(x=>t.includes(x))) { try { btn.click(); } catch {} }
    }
    document.dispatchEvent(new KeyboardEvent('keydown', {key:'Escape', code:'Escape', bubbles:true}));
    return true;
  })()`).catch(() => false);
}

async function bodyFlags() {
  return evalJS(`(() => {
    const text = document.body?.innerText || '';
    const perf = window.__YOKAN_AUDIT_PERF__ || {};
    const longTasks = Array.isArray(perf.longTasks) ? perf.longTasks : [];
    const rafDelays = Array.isArray(perf.rafDelays) ? perf.rafDelays : [];
    const memorySamples = Array.isArray(perf.memorySamples) ? perf.memorySamples : [];
    const latestMemory = memorySamples[memorySamples.length - 1] || {};
    const lastBeatAgeMs = Math.round(performance.now() - Number(perf.lastBeat || performance.now()));
    const lastPulseAgeMs = Math.round(performance.now() - Number(perf.lastPulse || performance.now()));
    const toMB = (bytes) => bytes ? Math.round(bytes / 1024 / 1024) : 0;
    const maxLongTask = Math.round(Math.max(Number(perf.maxLongTask || 0), ...longTasks.map((item) => Number(item.duration || 0)), 0));
    const maxRafDelay = Math.round(Math.max(Number(perf.maxRafDelay || 0), ...rafDelays.map((item) => Number(item.delay || 0)), 0));
    const portalText = document.querySelector('nextjs-portal')?.textContent || '';
    const hasNextError = /Runtime Error|Unhandled Runtime Error|Application error|Build Error|Failed to compile|Hydration failed|TypeError|ReferenceError|Cannot read properties|is not a function/i.test(portalText);
    return {
      title: document.title,
      path: location.pathname,
      hasRuntimeError: /Runtime Error|Unhandled Runtime Error|Application error|Hydration failed|TypeError|ReferenceError|Cannot read properties|is not a function/i.test(text),
      nextError: hasNextError,
      alerts: window.__YOKAN_AUDIT_ALERTS__ || [],
      perf: {
        maxLongTask,
        longTasksOverThreshold: longTasks.filter((item) => Number(item.duration || 0) >= ${LONG_TASK_THRESHOLD_MS}).length,
        longTaskSamples: longTasks.slice(-8),
        maxRafDelay,
        rafDelayOverThreshold: rafDelays.filter((item) => Number(item.delay || 0) >= ${RAF_DELAY_THRESHOLD_MS}).length,
        rafDelaySamples: rafDelays.slice(-8),
        lastBeatAgeMs,
        lastPulseAgeMs,
        frozen: lastPulseAgeMs > Math.max(5000, ${RAF_DELAY_THRESHOLD_MS} * 4),
        memorySampleCount: memorySamples.length,
        memoryUsedMB: toMB(Number(latestMemory.used || 0)),
        memoryTotalMB: toMB(Number(latestMemory.total || 0)),
        memoryLimitMB: toMB(Number(latestMemory.limit || 0)),
        memoryPeakMB: toMB(Number(perf.maxHeapBytes || 0)),
        observerError: perf.observerError || '',
      },
      textSample: text.slice(0, 500),
    };
  })()`, false, 12000).catch(e => ({
    hasRuntimeError: true,
    perf: {
      frozen: /timeout|Target closed|Execution context was destroyed|Cannot find context/i.test(String(e)),
      evalError: String(e).slice(0, 500),
      maxLongTask: 0,
      longTasksOverThreshold: 0,
      maxRafDelay: 0,
      rafDelayOverThreshold: 0,
    },
    textSample: String(e),
  }));
}

const report = [];

function perfFlags(entry) {
  return entry.bodyFlags?.perf || {};
}

function failedClickCount(entry) {
  return entry.clicked?.filter(c => c.ok === false).length || 0;
}

function okClickCount(entry) {
  return entry.clicked?.filter(c => c.ok).length || 0;
}

function skippedClickCount(entry) {
  return entry.clicked?.filter(c => c.skipped).length || 0;
}

function isBadEntry(entry) {
  const perf = perfFlags(entry);
  const interactionBad = entry.clicked?.some(c => (
    c.newExceptions > 0 ||
    c.ok === false ||
    c.runtimeErrorAfterClick ||
    c.frozenAfterClick ||
    (AUDIT_FAIL_ON_PERF && ((c.longTasksOverThresholdAfterClick || 0) > 0 || (c.rafDelayOverThresholdAfterClick || 0) > 0))
  ));
  const perfBad = AUDIT_FAIL_ON_PERF && ((perf.longTasksOverThreshold || 0) > 0 || (perf.rafDelayOverThreshold || 0) > 0);
  return !!(
    entry.error ||
    entry.timeout ||
    entry.exceptions?.length ||
    entry.bodyFlags?.hasRuntimeError ||
    entry.bodyFlags?.nextError ||
    perf.frozen ||
    perfBad ||
    interactionBad
  );
}

function persist() {
  writeFileSync(`${OUT_DIR}/report.json`, JSON.stringify(report, null, 2));
  const summary = report.map(r => {
    const perf = perfFlags(r);
    return {
      route: r.route,
      buttonCount: r.buttonCount,
      clickedCount: okClickCount(r),
      skippedCount: skippedClickCount(r),
      exceptions: r.exceptions.length,
      consoleErrors: r.console.length,
      failedClicks: failedClickCount(r),
      runtimeError: r.bodyFlags?.hasRuntimeError || false,
      timeout: !!r.timeout,
      error: r.error || '',
      maxLongTask: perf.maxLongTask || 0,
      longTasksOverThreshold: perf.longTasksOverThreshold || 0,
      maxRafDelay: perf.maxRafDelay || 0,
      rafDelayOverThreshold: perf.rafDelayOverThreshold || 0,
      lastBeatAgeMs: perf.lastBeatAgeMs || 0,
      lastPulseAgeMs: perf.lastPulseAgeMs || 0,
      memoryUsedMB: perf.memoryUsedMB || 0,
      memoryPeakMB: perf.memoryPeakMB || 0,
      frozen: !!perf.frozen,
      bad: isBadEntry(r),
    };
  });
  writeFileSync(`${OUT_DIR}/summary.json`, JSON.stringify(summary, null, 2));
}

async function auditRoute(route) {
  pageConsole = []; pageExceptions = []; pageReqFailures = [];
  const started = Date.now();
  const url = `${FRONTEND}${route}`;
  console.log(`\n[AUDIT] ${route}`);
  await send('Page.navigate', { url }, NAVIGATION_TIMEOUT_MS);
  await waitReady();
  await sleep(700);
  await evalJS(`window.__YOKAN_AUDIT_RESET_PERF__?.()`).catch(() => false);
  await evalJS(preparePage).catch(() => false);
  await sleep(250);
  const observed = new Map();
  const recorded = new Set();
  const clicked = [];
  let tested = 0;
  while (Date.now() - started <= ROUTE_TIMEOUT_MS) {
    await evalJS(preparePage).catch(() => false);
    const buttons = await evalJS(collectButtons).catch(e => {
      pageConsole.push({ type: 'error', text: `collectButtons failed: ${e.message || e}` });
      return [];
    });
    for (const item of buttons) observed.set(item.signature, item);
    const candidate = buttons.find((item) => {
      if (recorded.has(item.signature)) return false;
      return true;
    });
    if (!candidate) break;
    const b = candidate;
    if (Date.now() - started > ROUTE_TIMEOUT_MS) {
      if (!recorded.has(b.signature)) clicked.push({ skipped: 'route-timeout', text: b.text, role: b.role, id: b.id, signature: b.signature });
      break;
    }
    const skip = shouldSkip(b, route);
    if (skip) { clicked.push({ ...b, skipped: skip }); recorded.add(b.signature); continue; }
    if (tested >= MAX_PER_ROUTE) { clicked.push({ ...b, skipped: 'max-per-route' }); recorded.add(b.signature); continue; }
    recorded.add(b.signature);
    tested++;
    const beforeExc = pageExceptions.length;
    const beforeErr = pageConsole.length;
    const beforePath = await evalJS('location.pathname').catch(() => route);
    try {
      const res = await clickAuditId(b.id);
      await sleep(CLICK_SETTLE_MS);
      await closeOverlays();
      await sleep(80);
      const afterPath = await evalJS('location.pathname').catch(() => route);
      const flags = await bodyFlags();
      clicked.push({
        ...b,
        ok: !!res?.ok,
        clickResult: res,
        navigatedTo: afterPath !== beforePath ? afterPath : undefined,
        newExceptions: pageExceptions.length - beforeExc,
        newConsoleErrors: pageConsole.length - beforeErr,
        runtimeErrorAfterClick: flags.hasRuntimeError,
        maxLongTaskAfterClick: flags.perf?.maxLongTask || 0,
        longTasksOverThresholdAfterClick: flags.perf?.longTasksOverThreshold || 0,
        maxRafDelayAfterClick: flags.perf?.maxRafDelay || 0,
        rafDelayOverThresholdAfterClick: flags.perf?.rafDelayOverThreshold || 0,
        frozenAfterClick: !!flags.perf?.frozen,
      });
      if (afterPath !== route && route !== '/') {
        await send('Page.navigate', { url }, NAVIGATION_TIMEOUT_MS); await waitReady(); await sleep(300); await evalJS(preparePage).catch(() => false);
      }
    } catch (e) {
      clicked.push({ ...b, ok: false, error: String(e.message || e).slice(0, 500), newExceptions: pageExceptions.length - beforeExc, newConsoleErrors: pageConsole.length - beforeErr });
      await closeOverlays();
    }
  }
  const timeout = Date.now() - started > ROUTE_TIMEOUT_MS;
  const entry = { route, buttonCount: observed.size, clicked, console: pageConsole, exceptions: pageExceptions, requestFailures: pageReqFailures.slice(0, 20), bodyFlags: await bodyFlags(), elapsedMs: Date.now() - started, timeout };
  return entry;
}

for (const route of routes) {
  let entry;
  try {
    entry = await auditRoute(route);
  } catch (e) {
    entry = { route, buttonCount: 0, clicked: [], console: pageConsole, exceptions: pageExceptions, requestFailures: pageReqFailures.slice(0, 20), bodyFlags: await bodyFlags(), error: String(e.message || e), timeout: /timeout/i.test(String(e.message || e)) };
  }
  report.push(entry);
  persist();
  const perf = perfFlags(entry);
  const bad = isBadEntry(entry);
  console.log(`[AUDIT] ${route}: buttons=${entry.buttonCount}, clicked=${okClickCount(entry)}, skipped=${skippedClickCount(entry)}, exceptions=${entry.exceptions.length}, console=${entry.console.length}, maxLongTask=${perf.maxLongTask || 0}ms, maxRafDelay=${perf.maxRafDelay || 0}ms, frozen=${!!perf.frozen}, bad=${!!bad}`);
}

persist();
console.log(`\n[AUDIT] wrote ${OUT_DIR}/report.json`);
const summary = JSON.parse(readFileSync(`${OUT_DIR}/summary.json`, 'utf8'));
console.table(summary);
await send('Browser.close').catch(() => {});
const badRoutes = report.filter(isBadEntry).map((entry) => entry.route);
if (badRoutes.length) {
  console.error(`[AUDIT] bad routes: ${badRoutes.join(', ')}`);
}
process.exit(AUDIT_FAIL_ON_BAD && badRoutes.length ? 1 : 0);
