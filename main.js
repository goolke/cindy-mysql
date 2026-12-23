// 插件后台：把 AI 的工具调用转给本地 MySQL 连接进程。
// 这里只读取非敏感的连接信息（/kv）和凭证“是否已保存”的状态；
// 密码和字段密钥由宿主直接注入 Node 进程，这里拿不到原文。

const CHANNEL = 'mysql-vault';

const TOOL_METHODS = {
  mysql_ping: 'db/ping',
  mysql_schema: 'db/schema',
  mysql_query: 'db/query',
  mysql_execute: 'db/execute',
  mysql_export: 'db/export',
  mysql_export_status: 'export/status',
  mysql_dictionary: 'db/dictionary',
};

class PluginError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

async function loadConn() {
  const cfg = await (await fetch('/kv')).json();
  return {
    host: cfg.host || '',
    port: cfg.port || 3306,
    user: cfg.user || '',
    database: cfg.database || '',
    ssl: cfg.ssl || 'off',
    serverPublicKey: typeof cfg.serverPublicKey === 'string' ? cfg.serverPublicKey : '',
    base64Style: cfg.base64Style === 'plain' ? 'plain' : 'mysql',
    encryptedColumns: Array.isArray(cfg.encryptedColumns) ? cfg.encryptedColumns : [],
    extraDatabases: Array.isArray(cfg.extraDatabases) ? cfg.extraDatabases : [],
    guideTable: typeof cfg.guideTable === 'string' ? cfg.guideTable : '',
  };
}

// 只查“是否已保存”，拿不到原文。
async function savedSecrets() {
  try {
    const res = await fetch('/secrets');
    if (!res.ok) return null;
    const list = await res.json();
    if (!Array.isArray(list)) return null; // 格式未知时按“可能已保存”处理
    const saved = new Set();
    for (const s of list) if (s && s.saved) saved.add(s.key);
    return saved;
  } catch {
    return null;
  }
}

function buildParams(tool, args, conn, callId) {
  args = args || {};
  const ctx = args.session_context || null;
  if (tool === 'mysql_schema') return { conn, table: args.table, database: args.database, pattern: args.pattern };
  if (tool === 'mysql_query') return { conn, sql: args.sql, values: args.params, encryptParams: args.encrypt_params, maxRows: args.max_rows };
  if (tool === 'mysql_execute') {
    if (ctx && ctx.workdir_is_read_only) {
      throw new PluginError('当前任务处于只读模式（例如计划模式），不能修改数据库。', 'MYSQL_READ_ONLY_TASK');
    }
    return { conn, sql: args.sql, values: args.params, encryptParams: args.encrypt_params };
  }
  if (tool === 'mysql_dictionary') {
    if (ctx && ctx.workdir_is_read_only) {
      throw new PluginError('当前任务处于只读模式（例如计划模式），不能修改数据字典。', 'MYSQL_READ_ONLY_TASK');
    }
    return { conn, action: args.action, table: args.table, column: args.column, cn_name: args.cn_name, note: args.note, pitfall: args.pitfall };
  }
  if (tool === 'mysql_export') {
    if (!ctx || !ctx.workdir || !ctx.workdir_is_local) {
      throw new PluginError('当前任务的工作目录不在这台电脑上（例如 SSH 远程工作区），无法导出到本地文件。', 'MYSQL_NO_LOCAL_WORKDIR');
    }
    if (ctx.workdir_is_read_only) {
      throw new PluginError('当前任务处于只读模式（例如计划模式），不能写入导出文件。', 'MYSQL_READ_ONLY_TASK');
    }
    return {
      conn,
      sql: args.sql,
      values: args.params,
      encryptParams: args.encrypt_params,
      encryptedMode: args.encrypted_fields,
      fileName: args.file_name,
      format: args.format,
      bom: args.excel_bom === true,
      waitSeconds: args.wait_seconds,
      timeoutMinutes: args.timeout_minutes,
      compress: args.compress,
      parallel: args.parallel,
      splitBy: args.split_by,
      gzip: args.gzip === true,
      workdir: ctx.workdir,
      exportId: callId,
    };
  }
  if (tool === 'mysql_export_status') {
    return {
      jobId: args.job_id,
      waitSeconds: args.wait_seconds,
      action: args.action,
      exportId: callId,
    };
  }
  return { conn };
}

// 只有真正用到字段密钥时才走带密钥的方法：
// - 有 encrypt_params：必须有密钥（缺了由宿主弹保密输入卡）；
// - 只是配了加密字段：密钥已保存才走；没保存就按密文返回，不打断（定时任务也不会卡住）。
async function needsFieldKey(method, params, conn) {
  const hasEncParams = Array.isArray(params.encryptParams) && params.encryptParams.length > 0;
  if (hasEncParams) return true;
  const usesColumns = conn.encryptedColumns.length > 0 &&
    (method === 'db/query' || method === 'db/execute' || (method === 'db/export' && params.encryptedMode !== 'cipher'));
  if (!usesColumns) return false;
  const saved = await savedSecrets();
  return saved === null || saved.has('field_key');
}

// 宿主侧失败里，这些可以确定语句没有发出（权限、配置、参数被拒等）；其余（超时、取消、进程异常）结果未知。
const NOT_SENT = /PERMISSION|DENIED|SETUP|NOT_CONFIGURED|INVALID|TOO_LARGE|PARAMS|NOT_FOUND|DISABLED|ASLEEP|UNAVAILABLE_BEFORE/i;

async function callWorkerSafe(method, params, callId, long) {
  try {
    return await callWorker(method, params, callId, long);
  } catch (err) {
    return { ok: false, errorCode: 'CALL_FAILED', message: String((err && err.message) || err) };
  }
}

async function callWorker(method, params, callId, long) {
  // 修改数据最长约 100 秒（连接 10s + 查询加密模式 30s + 执行 60s），留足余量，避免宿主先超时。
  const isWrite = method.startsWith('db/execute');
  const req = { method, params, timeoutMs: long || isWrite ? 120000 : 90000 };
  if (long) req.maxTotalMs = 300000; // 导出与状态轮询：单次最多等 100 秒，Node 定时报进度续期
  if (callId) {
    req.callId = callId;
    req.cancelWithCall = true; // 缺凭证时由宿主弹保密输入卡；调用取消时一并结束
  }
  return cindy.node.request(req);
}

// 插件错误码统一加 MYSQL_ 前缀，避免与宿主保留码（TIMEOUT / INTERNAL 等）冲突。
function pluginCode(raw) {
  const code = String(raw || 'FAILED').replace(/[^A-Z0-9_]/gi, '_').toUpperCase();
  return (code.startsWith('MYSQL_') ? code : 'MYSQL_' + code).slice(0, 64);
}

// 把 Node 返回整理成 { ok, result } 或 { ok:false, code, message, fromWorker }。
function unwrap(response) {
  if (response && response.ok && response.result && response.result.__error) {
    const e = response.result.__error;
    return { ok: false, fromWorker: true, code: pluginCode(e.errorCode), message: e.message };
  }
  if (response && response.ok) return { ok: true, result: response.result };
  return { ok: false, fromWorker: false, code: pluginCode(response && response.errorCode), message: (response && response.message) || '' };
}

// 导出进度：转成工具心跳，避免长导出被当成超时。
const exportProgress = new Set();
function onNodeNotification(msg) {
  if (msg.method !== 'export/progress') return;
  const p = msg.params || {};
  if (exportProgress.has(p.exportId)) {
    cindy.send({ type: 'tool-progress', callId: p.exportId, message: `已导出 ${p.rows} 行` });
  }
}

cindy.onHostMessage(async function (msg) {
  if (msg.type === 'event' && msg.name === 'node-notification') { onNodeNotification(msg); return; }
  if (msg.type !== 'tool-call') return;
  const method = TOOL_METHODS[msg.tool];
  if (!method) return;
  const isExport = method === 'db/export';
  const isExportStatus = method === 'export/status';
  const isLong = isExport || isExportStatus;
  try {
    const conn = isExportStatus ? null : await loadConn();
    const params = buildParams(msg.tool, msg.args, conn, msg.callId);
    if (isLong) exportProgress.add(msg.callId);
    const rpcMethod = (!isExportStatus && await needsFieldKey(method, params, conn)) ? method + '-enc' : method;
    const r = unwrap(await callWorkerSafe(rpcMethod, params, msg.callId, isLong));
    if (!r.ok) {
      // 首次导出调用还没交卷就被取消/超时时，通知 Node 停止仍在进行的导出并删除临时文件；
      // mysql_export_status 中断不影响后台继续导出。
      if (isExport && !r.fromWorker) cindy.node.request({ method: 'export/cancel', params: { exportId: msg.callId } }).catch(() => {});
      let code = r.code;
      let message = r.message || '数据库调用失败，请稍后重试或在插件设置里点「测试连接」排查。';
      // 修改数据时，宿主超时、取消或进程异常意味着插件没拿到结果，但数据库里可能已经执行。
      if ((method === 'db/execute' || method === 'db/dictionary') && !r.fromWorker && !NOT_SENT.test(r.code)) {
        code = 'MYSQL_UNKNOWN_OUTCOME';
        message = '插件没有拿到这条修改的执行结果（' + (r.message || '调用中断') + '）。修改可能已经在数据库里执行，请先用 mysql_query 查询确认，不要直接重试。';
      }
      await cindy.send({ type: 'tool-result', callId: msg.callId, ok: false, errorCode: code, message });
      return;
    }
    await cindy.send({ type: 'tool-result', callId: msg.callId, ok: true, result: r.result });
  } catch (err) {
    await cindy.send({
      type: 'tool-result', callId: msg.callId, ok: false,
      errorCode: err instanceof PluginError ? err.code : 'MYSQL_PLUGIN_ERROR',
      message: err instanceof PluginError ? err.message : '插件运行出错：' + String((err && err.message) || err) + '。',
    });
  } finally {
    exportProgress.delete(msg.callId);
  }
});

// 设置页「测试连接」「测试解密」：设置页经 BroadcastChannel 发请求，这里转给 Node 进程。
// 消息里只有主机、端口等非敏感信息；密码和密钥仍由宿主注入。
const channel = new BroadcastChannel(CHANNEL);
const handled = new Set();
channel.onmessage = async function (event) {
  const data = event.data || {};
  const methods = { 'test-connection': 'db/ping', 'test-decrypt': 'db/decrypt-check' };
  const method = methods[data.type];
  if (!method || !data.reqId || handled.has(data.reqId)) return;
  handled.add(data.reqId);
  let reply;
  try {
    const saved = await savedSecrets();
    if (saved && !saved.has('db_password')) {
      reply = { ok: false, message: '还没有保存数据库密码，请先在上方保存密码。' };
    } else if (saved && method === 'db/decrypt-check' && !saved.has('field_key')) {
      reply = { ok: false, message: '还没有保存字段解密密钥，请先保存密钥。' };
    } else {
      const r = unwrap(await callWorkerSafe(method, { conn: await loadConn() }));
      reply = r.ok ? { ok: true, result: r.result } : { ok: false, message: r.message || '连接失败' };
    }
  } catch (err) {
    reply = { ok: false, message: String((err && err.message) || err) };
  }
  channel.postMessage(Object.assign({ type: 'test-result', reqId: data.reqId }, reply));
};
