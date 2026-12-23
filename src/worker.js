'use strict';
// MySQL 连接进程（JSON-RPC over stdio）。
// 数据库密码和字段解密密钥只从宿主注入的 request.cindy.secrets 读取：每次请求现用现取，
// 不缓存、不落盘、不写日志。秘密从设计上不进入任何返回值：不拼进 SQL、不放进结果，
// 也不在输出里做“发现原文就替换”的事后过滤（那种过滤会变成可被利用的猜测预言机）。
// 修改后执行 `npm run build` 重新生成 node/worker.cjs。

const readline = require('node:readline');
const nodeCrypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const v8 = require('node:v8');
const zlib = require('node:zlib');
const mysql = require('mysql2');
const { ByteWriter, ParquetWriter } = require('hyparquet-writer');

const PASSWORD_SECRET = 'db_password';
const FIELD_KEY_SECRET = 'field_key';
const CONNECT_TIMEOUT_MS = 10000;
const READ_TIMEOUT_MS = 30000;
const WRITE_TIMEOUT_MS = 60000;
const DEFAULT_MAX_ROWS = 100;
const HARD_MAX_ROWS = 1000;
const MAX_CELL_CHARS = 2000;
const MAX_RESULT_BYTES = 200 * 1024; // 返回给 AI 的结果上限
const MAX_REPLY_BYTES = 900 * 1024; // stdout 单行上限 1MB，留余量
const MAX_SQL_CHARS = 100000;
const UNSIGNED_FLAG = 32;

function reply(message) {
  let line = JSON.stringify(message);
  if (Buffer.byteLength(line) > MAX_REPLY_BYTES && message.id !== undefined) {
    line = JSON.stringify({
      jsonrpc: '2.0',
      id: message.id,
      error: { code: -32000, message: '结果太大，无法返回。请减少列数、缩短列别名或加 LIMIT；大量数据请用 mysql_export 导出文件。', data: { errorCode: 'RESULT_TOO_LARGE' } },
    });
  }
  process.stdout.write(line + '\n');
}

class UserError extends Error {
  constructor(message, code) {
    super(message);
    this.userCode = code || 'BAD_REQUEST';
  }
}

// ---------- 连接参数与凭证 ----------

// 加密字段配置：每项 "表名.字段名" 或 "字段名"（当前库任意表的同名字段）。
function parseEncryptedColumns(list) {
  if (!Array.isArray(list)) return [];
  const rules = [];
  for (const raw of list.slice(0, 50)) {
    const s = String(raw || '').trim().replace(/`/g, '');
    if (!s) continue;
    const parts = s.split('.');
    if (parts.length === 1) rules.push({ table: null, column: parts[0].toLowerCase() });
    else if (parts.length === 2) rules.push({ table: parts[0].toLowerCase(), column: parts[1].toLowerCase() });
  }
  return rules;
}

function readConnParams(params) {
  const c = (params && params.conn) || {};
  const host = String(c.host || '').trim();
  const user = String(c.user || '').trim();
  const database = String(c.database || '').trim();
  const port = c.port === undefined || c.port === '' ? 3306 : Number(c.port);
  if (!host || !user || !database) {
    throw new UserError('还没填完连接信息：请在 Cindy 插件页打开「MySQL」的设置，填写主机、用户名和数据库名。', 'NOT_CONFIGURED');
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new UserError('端口无效：请在插件设置里填写 1–65535 之间的端口（MySQL 默认 3306）。', 'NOT_CONFIGURED');
  }
  const sslMode = ['off', 'verify', 'no-verify'].includes(c.ssl) ? c.ssl : 'off';
  const serverPublicKey = typeof c.serverPublicKey === 'string' && c.serverPublicKey.includes('BEGIN PUBLIC KEY')
    ? c.serverPublicKey.trim() : '';
  const b64Style = c.base64Style === 'plain' ? 'plain' : 'mysql';
  return {
    host, port, user, database, sslMode, serverPublicKey, b64Style,
    encrypted: parseEncryptedColumns(c.encryptedColumns),
    extraDatabases: parseExtraDatabases(c.extraDatabases, database),
    guideTable: parseGuideTable(c.guideTable, database),
  };
}

// 额外可查看的库：mysql_schema 除默认库外还能列出、查看这些库的表。
function parseExtraDatabases(list, database) {
  if (!Array.isArray(list)) return [];
  const seen = new Set([database.toLowerCase()]);
  const out = [];
  for (const raw of list.slice(0, 20)) {
    const s = String(raw || '').trim().replace(/`/g, '');
    if (!s || !IDENT.test(s) || seen.has(s.toLowerCase())) continue;
    seen.add(s.toLowerCase());
    out.push(s);
  }
  return out;
}

// 数据字典：「库名.表名」或「表名」（默认库）。表结构约定见 README。
function parseGuideTable(raw, database) {
  const s = String(raw || '').trim().replace(/`/g, '');
  if (!s) return null;
  const parts = s.split('.');
  const db = parts.length === 2 ? parts[0] : database;
  const table = parts.length === 2 ? parts[1] : parts[0];
  if (parts.length > 2 || !IDENT.test(db) || !IDENT.test(table)) return null;
  return { db, table };
}

function secretOf(request, key) {
  const secrets = request && request.cindy && request.cindy.secrets;
  const value = secrets && secrets[key];
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function readPassword(request) {
  const value = secretOf(request, PASSWORD_SECRET);
  if (!value) {
    throw new UserError('还没有保存数据库密码：请在插件设置里填写密码（密码只存进 Cindy 加密保险库，不会出现在对话里）。', 'NOT_CONFIGURED');
  }
  return value;
}

function openConnection(conn, password, extra) {
  const options = {
    host: conn.host,
    port: conn.port,
    user: conn.user,
    password,
    database: conn.database,
    charset: 'utf8mb4',
    connectTimeout: CONNECT_TIMEOUT_MS,
    multipleStatements: false, // 一次只允许一条语句
    dateStrings: true,
    supportBigNumbers: true,
    bigNumberStrings: true,
    decimalNumbers: false,
    rowsAsArray: true,
  };
  if (conn.sslMode === 'verify') options.ssl = { rejectUnauthorized: true };
  if (conn.sslMode === 'no-verify') options.ssl = { rejectUnauthorized: false };
  // 不加密连接 + MySQL 8 caching_sha2_password 完整认证时，用用户固定的服务器公钥加密密码；
  // 不打开 allowPublicKeyRetrieval（中间人可借此替换公钥拿到密码）。
  if (conn.serverPublicKey) options.serverPublicKey = conn.serverPublicKey;
  if (extra && extra.compress) options.compress = true; // MySQL 协议压缩（zlib），只在导出时按需开启
  // 空闲 30 秒后开始 TCP 保活探测：链路被静默丢弃时，系统能在有限时间内发现连接已断。
  options.keepAliveInitialDelay = 30000;
  return new Promise((resolve, reject) => {
    const c = mysql.createConnection(options);
    c.connect((err) => (err ? reject(err) : resolve(c)));
    // 断线时 mysql2 只把错误发给带回调的查询；流式查询（没有回调）收不到，这里转告它们。
    c.on('error', (err) => failPending(c, err));
  });
}

// 让这个连接上所有等待中的查询立即报错（断开或断线时调用）。
function failPending(c, err) {
  const aborts = [];
  if (c.cindyAbort) aborts.push(c.cindyAbort);
  c.cindyAbort = null;
  if (c.cindyPending) { aborts.push(...c.cindyPending); c.cindyPending.clear(); }
  for (const abort of aborts) {
    let e = err;
    if (!e) {
      e = new Error('连接已断开');
      e.code = 'CINDY_CONN_CLOSED';
    }
    if (typeof e === 'object') e.fatal = true;
    abort(e);
  }
}

// 登记一个等待中的查询：closeHard 断开连接时会立即让它报错，不用等查询超时。
function trackPending(c, reject) {
  let settled = false;
  const abort = (err) => { if (!settled) { settled = true; reject(err); } };
  if (!c.cindyPending) c.cindyPending = new Set();
  c.cindyPending.add(abort);
  return (fn) => {
    c.cindyPending.delete(abort);
    if (!settled) { settled = true; fn(); }
  };
}

function runSimple(c, sql, values, timeout) {
  return new Promise((resolve, reject) => {
    const settle = trackPending(c, reject);
    c.query({ sql, values, timeout: timeout || READ_TIMEOUT_MS, rowsAsArray: false }, (err, rows) => settle(() => (err ? reject(err) : resolve(rows))));
  });
}

function closeQuietly(c) {
  if (!c) return;
  try { c.destroy(); } catch { /* ignore */ }
}

// 立即断开（导出用）：mysql2 的 destroy() 只关发送方向，正在进行的查询还会把剩下的结果全部收完、
// 期间也不报错。这里直接销毁 socket，并通知仍在等这个连接的分段拉取。
function closeHard(c, err) {
  if (!c) return;
  try { c.destroy(); } catch { /* ignore */ }
  try { if (c.stream && !c.stream.destroyed) c.stream.destroy(); } catch { /* ignore */ }
  failPending(c, err);
}

// 连接层面的错误（断线、超时等），换一个连接重拉同一段有望成功；SQL 本身的错误不算。
function isConnError(err) {
  if (!err) return false;
  if (err.fatal) return true;
  return /^(PROTOCOL_|ECONNRESET$|ETIMEDOUT$|EPIPE$|CINDY_CONN_CLOSED$|CINDY_STALLED$)/.test(String(err.code || ''));
}

// ---------- 字段加解密（与 MySQL AES_ENCRYPT / AES_DECRYPT 一致）----------

const ECB_MODES = { 'aes-128-ecb': 16, 'aes-192-ecb': 24, 'aes-256-ecb': 32 };
const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const utf8Strict = new TextDecoder('utf-8', { fatal: true });

// MySQL 的密钥折叠：按目标长度循环异或，短于目标长度时补 0。
function mysqlAesKey(keyText, size) {
  const out = Buffer.alloc(size);
  const bytes = Buffer.from(keyText, 'utf8');
  for (let i = 0; i < bytes.length; i++) out[i % size] ^= bytes[i];
  return out;
}

// 读取服务器当前的 block_encryption_mode，保证和库里 AES_ENCRYPT 的结果一致。
async function makeFieldCipher(c, keyText, b64Style) {
  const [row] = await runSimple(c, 'SELECT @@SESSION.block_encryption_mode AS mode');
  const mode = String((row && row.mode) || 'aes-128-ecb').toLowerCase();
  const size = ECB_MODES[mode];
  if (!size) {
    throw new UserError(`服务器的 block_encryption_mode 是 ${mode}，需要初始向量（IV），插件目前只支持 MySQL 默认的 ECB 模式。`, 'UNSUPPORTED_ENCRYPTION');
  }
  const key = mysqlAesKey(keyText, size);
  return {
    mode,
    // 对应 CONVERT(AES_DECRYPT(FROM_BASE64(col), key) USING utf8mb4)
    decrypt(value) {
      if (value === null || value === undefined) return { ok: true, value: null };
      const text = (Buffer.isBuffer(value) ? value.toString('latin1') : String(value)).replace(/\s+/g, '');
      if (text === '') return { ok: true, value: null }; // MySQL: AES_DECRYPT(FROM_BASE64('')) 为 NULL
      if (text.length % 4 !== 0 || !STRICT_BASE64.test(text)) return { ok: false };
      try {
        const data = Buffer.from(text, 'base64');
        if (data.length === 0 || data.length % 16 !== 0) return { ok: false };
        const d = nodeCrypto.createDecipheriv(mode, key, null);
        return { ok: true, value: utf8Strict.decode(Buffer.concat([d.update(data), d.final()])) };
      } catch {
        return { ok: false };
      }
    },
    // 对应 TO_BASE64(AES_ENCRYPT(value, key))
    encrypt(value) {
      const e = nodeCrypto.createCipheriv(mode, key, null);
      const b64 = Buffer.concat([e.update(Buffer.from(value, 'utf8')), e.final()]).toString('base64');
      // mysql：与 MySQL TO_BASE64 一致，每 76 字符换行；plain：应用层常见的不换行写法
      return b64Style === 'plain' ? b64 : b64.replace(/(.{76})(?=.)/g, '$1\n');
    },
  };
}

// 按结果列的元数据（所在库、原始表名、原始字段名）判断是否为加密字段；别名不影响。
function ruleMatches(rules, conn, schema, table, column) {
  if (!rules.length) return false;
  if (schema !== undefined && schema !== null && String(schema).toLowerCase() !== conn.database.toLowerCase()) return false;
  const t = String(table || '').toLowerCase();
  const col = String(column || '').toLowerCase();
  if (!col || !t) return false;
  return rules.some((r) => r.column === col && (r.table === null || r.table === t));
}

function readEncryptParams(params, values) {
  const idx = params && params.encryptParams;
  if (idx === undefined || idx === null || (Array.isArray(idx) && idx.length === 0)) return [];
  if (!Array.isArray(idx) || idx.some((i) => !Number.isInteger(i) || i < 0)) {
    throw new UserError('encrypt_params 必须是由下标（从 0 开始）组成的数组，指向 params 里需要先加密的值。');
  }
  if (!values || idx.some((i) => i >= values.length)) {
    throw new UserError('encrypt_params 里的下标超出了 params 的长度。');
  }
  for (const i of idx) {
    const v = values[i];
    if (v === null || v === undefined || typeof v === 'string') continue;
    if (typeof v === 'number' && Number.isSafeInteger(v)) continue;
    throw new UserError(`params[${i}] 需要加密，但它不是字符串或整数。请把要加密的值按库里明文的原样写成字符串。`);
  }
  return idx;
}

function applyEncryptParams(values, idx, cipher) {
  if (!idx.length) return values;
  const out = values.slice();
  for (const i of idx) {
    if (out[i] === null || out[i] === undefined) continue; // NULL 保持 NULL
    out[i] = cipher.encrypt(String(out[i]));
  }
  return out;
}

// ---------- 结果整形 ----------

function cell(value) {
  if (value === null || value === undefined) return null;
  if (Buffer.isBuffer(value)) {
    return value.length <= 32 ? '0x' + value.toString('hex') : `<二进制 ${value.length} 字节>`;
  }
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'object') {
    const s = JSON.stringify(value);
    return s.length > MAX_CELL_CHARS ? s.slice(0, MAX_CELL_CHARS) + `…(共 ${s.length} 字符，已截断)` : value;
  }
  if (typeof value === 'string' && value.length > MAX_CELL_CHARS) {
    return value.slice(0, MAX_CELL_CHARS) + `…(共 ${value.length} 字符，已截断)`;
  }
  return value;
}

function isHeader(row) {
  return row && !Array.isArray(row) && typeof row === 'object' && 'affectedRows' in row;
}

function headerInfo(h) {
  return {
    affectedRows: h.affectedRows,
    changedRows: h.changedRows,
    insertId: h.insertId === 0 ? undefined : String(h.insertId),
    warnings: h.warningStatus,
    info: h.info || undefined,
  };
}

// 流式读取。只收集第一个结果集；取够 maxRows 后：
// - 只读查询（stopEarly=true）直接断开连接，避免把整张大表拉进内存；
// - 写操作（stopEarly=false）继续把剩余结果读完再丢弃，保证存储过程等完整执行。
function streamRows(c, sql, values, maxRows, timeout, crypt, conn, stopEarly) {
  return new Promise((resolve, reject) => {
    let columns = [];
    let encIdx = [];
    const rows = [];
    let header = null;
    let truncated = false;
    let bytes = 0;
    let done = false;
    let decryptFailures = 0;
    let resultSets = 0;
    const finish = (extra) => {
      if (done) return;
      done = true;
      const encColumns = encIdx.map((i) => columns[i]);
      resolve({ columns, rows, header, truncated, encColumns, decrypted: !!(crypt && crypt.cipher), decryptFailures, resultSets, ...extra });
    };
    const q = c.query({ sql, values, timeout, rowsAsArray: true });
    q.on('fields', (fields) => {
      resultSets++;
      if (resultSets > 1 || !Array.isArray(fields)) return;
      columns = fields.map((f) => f.name);
      bytes += Buffer.byteLength(JSON.stringify(columns)) * 2;
      encIdx = crypt && crypt.rules.length
        ? fields.map((f, i) => (ruleMatches(crypt.rules, conn, f.schema, f.orgTable, f.orgName) ? i : -1)).filter((i) => i >= 0)
        : [];
    });
    q.on('result', (row) => {
      if (done) return;
      if (isHeader(row)) { if (!header) header = row; return; }
      if (resultSets > 1 || truncated) return; // 只保留第一个结果集
      if (rows.length >= maxRows || bytes > MAX_RESULT_BYTES) {
        truncated = true;
        if (stopEarly) {
          finish({ truncatedReason: rows.length >= maxRows ? 'rows' : 'bytes' });
          closeQuietly(c);
        }
        return;
      }
      if (Array.isArray(row) && encIdx.length && crypt.cipher) {
        for (const i of encIdx) {
          const r = crypt.cipher.decrypt(row[i]);
          if (r.ok) row[i] = r.value;
          else { row[i] = '[解密失败]'; decryptFailures++; }
        }
      }
      const shaped = Array.isArray(row) ? row.map(cell) : row;
      bytes += Buffer.byteLength(JSON.stringify(shaped));
      if (bytes > MAX_RESULT_BYTES) {
        truncated = true;
        if (stopEarly) { finish({ truncatedReason: 'bytes' }); closeQuietly(c); }
        return;
      }
      rows.push(shaped);
    });
    q.on('error', (err) => { if (!done) { done = true; reject(err); } });
    q.on('end', () => finish({ truncatedReason: bytes > MAX_RESULT_BYTES ? 'bytes' : 'rows' }));
  });
}

function shapeRowResult(r, maxRows) {
  if (r.header && r.columns.length === 0) return { kind: 'ok', ...headerInfo(r.header) };
  const out = { kind: 'rows', columns: r.columns, rows: r.rows, rowCount: r.rows.length, truncated: r.truncated };
  const notes = [];
  if (r.encColumns && r.encColumns.length) {
    if (r.decrypted) {
      out.decryptedColumns = r.encColumns;
      if (r.decryptFailures) notes.push(`有 ${r.decryptFailures} 个加密值没能解密（标记为 [解密失败]），可能是数据不是用当前密钥加密的。`);
    } else {
      out.encryptedColumns = r.encColumns;
      notes.push('这些列是加密字段，但还没有保存解密密钥，返回的是密文。请在插件设置里保存「字段解密密钥」。');
    }
  }
  if (r.resultSets > 1) notes.push(`语句返回了 ${r.resultSets} 个结果集，这里只返回第一个。`);
  if (r.truncated) {
    notes.push(r.truncatedReason === 'bytes'
      ? `结果太大，只返回了前 ${r.rows.length} 行。请减少列或加 WHERE / LIMIT；大量数据请用 mysql_export。`
      : `只返回了前 ${maxRows} 行，后面还有数据。需要统计请用 COUNT/聚合，需要更多请加 LIMIT/OFFSET 分页或用 mysql_export。`);
  }
  if (notes.length) out.note = notes.join(' ');
  return out;
}

// ---------- 只读校验 ----------

const READ_KEYWORDS = new Set(['select', 'show', 'describe', 'desc', 'explain', 'with', 'table', 'values']);

// 去掉普通注释（保留字符串内容），用于判断语句类型。
// MySQL 的 "-- " 注释要求后面紧跟 ASCII 空白或控制字符；这里严格按此判断，避免与服务器解析不一致。
function stripComments(sql) {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === '\\' && quote !== '`') { j += 2; continue; }
        if (sql[j] === quote) {
          if (sql[j + 1] === quote) { j += 2; continue; }
          break;
        }
        j++;
      }
      out += ' ' + quote + quote + ' '; // 字符串内容替换为空，避免误判关键字
      i = j + 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      out += ' ';
      continue;
    }
    const third = sql.charCodeAt(i + 2);
    if ((ch === '-' && next === '-' && (Number.isNaN(third) || third <= 0x20)) || ch === '#') {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end + 1;
      out += ' ';
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

// 去掉注释但原样保留字符串和反引号标识符，用于把用户 SQL 包进分段查询（结果要真正执行）。
function stripCommentsKeepQuoted(sql) {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === '\\' && quote !== '`') { j += 2; continue; }
        if (sql[j] === quote) {
          if (sql[j + 1] === quote) { j += 2; continue; }
          break;
        }
        j++;
      }
      out += sql.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      out += ' ';
      continue;
    }
    const third = sql.charCodeAt(i + 2);
    if ((ch === '-' && next === '-' && (Number.isNaN(third) || third <= 0x20)) || ch === '#') {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end + 1;
      out += ' ';
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function assertReadOnly(sql, toolName) {
  if (/\/\*[!+]/.test(sql)) {
    throw new UserError('只读查询不允许使用 /*! ... */ 这类可执行注释，请去掉后重试。');
  }
  // 保守检查：原始文本里出现 OUTFILE / DUMPFILE 一律拒绝，不依赖注释和引号解析。
  if (/(outfile|dumpfile)/i.test(sql)) {
    throw new UserError('只读查询不允许 INTO OUTFILE / DUMPFILE（如果只是字段值里含这个词，请改用参数 params 传入）。');
  }
  const bare = stripComments(sql).trim().replace(/^\(+\s*/, '');
  const first = (bare.match(/^[a-zA-Z]+/) || [''])[0].toLowerCase();
  if (!READ_KEYWORDS.has(first)) {
    throw new UserError((toolName || 'mysql_query') + ' 只能执行读取语句（SELECT / SHOW / DESCRIBE / EXPLAIN / WITH）。要修改数据或表结构，请改用 mysql_execute。');
  }
  const body = bare.replace(/;\s*$/, '');
  if (body.includes(';')) {
    throw new UserError('一次只能执行一条 SQL，请拆开分别调用。');
  }
}

function assertSqlShape(sql) {
  if (typeof sql !== 'string' || !sql.trim()) throw new UserError('缺少 sql 参数。');
  if (sql.length > MAX_SQL_CHARS) throw new UserError(`SQL 太长（超过 ${MAX_SQL_CHARS} 字符），请拆分。`);
  // 控制字符会让插件和 MySQL 对注释、字符串的切分不一致，从而绕过检查；正常 SQL 用不到。
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/.test(sql)) {
    throw new UserError('SQL 里含有不可见的控制字符，已拒绝执行。请去掉后重试。', 'BAD_SQL_CHARS');
  }
}

function readValues(params) {
  const v = params && params.values;
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v)) throw new UserError('params 必须是数组，按顺序对应 SQL 里的 ? 占位符。');
  return v;
}

function readMaxRows(params) {
  const n = params && params.maxRows;
  if (n === undefined || n === null || n === '') return DEFAULT_MAX_ROWS;
  const v = Number(n);
  if (!Number.isInteger(v) || v < 1) throw new UserError('max_rows 必须是正整数。');
  return Math.min(v, HARD_MAX_ROWS);
}

// ---------- 方法 ----------

async function withConnection(request, fn, kind) {
  const conn = readConnParams(request.params);
  const password = readPassword(request);
  let c;
  try {
    c = await openConnection(conn, password);
    await normalizeSqlMode(c);
    return await fn(c, conn);
  } catch (err) {
    throw friendlyError(err, conn, kind);
  } finally {
    closeQuietly(c);
  }
}

// 插件按 MySQL 默认规则解析引号和反斜杠；会话若开了 ANSI_QUOTES / NO_BACKSLASH_ESCAPES，
// 服务器的切分会和插件不一致，可能让账号语句检查失效。这里在本会话里去掉这两项。
async function normalizeSqlMode(c) {
  const [row] = await runSimple(c, 'SELECT @@SESSION.sql_mode AS m');
  const modes = String((row && row.m) || '').split(',').filter(Boolean);
  const kept = modes.filter((m) => m !== 'ANSI_QUOTES' && m !== 'NO_BACKSLASH_ESCAPES' && m !== 'ANSI');
  if (kept.length !== modes.length) await runSimple(c, 'SET SESSION sql_mode = ?', [kept.join(',')]);
}

// 准备加解密上下文：没配加密字段且不需要加密参数时不读密钥。
async function prepareCrypt(c, conn, request, needEncrypt) {
  if (!conn.encrypted.length && !needEncrypt) return null;
  const keyText = secretOf(request, FIELD_KEY_SECRET);
  if (!keyText) {
    if (needEncrypt) throw new UserError('还没有保存字段解密密钥，无法加密 encrypt_params 指定的值。请在插件设置里保存「字段解密密钥」。', 'NOT_CONFIGURED');
    return { rules: conn.encrypted, cipher: null };
  }
  return { rules: conn.encrypted, cipher: await makeFieldCipher(c, keyText, conn.b64Style) };
}

const SYSTEM_SCHEMAS = ['mysql', 'sys', 'performance_schema', 'information_schema'];
function grantPatternHitsSystem(dbPart) {
  const raw = String(dbPart || '').replace(/^`|`$/g, '');
  if (!raw || raw === '*') return false;
  let re = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\' && (raw[i + 1] === '_' || raw[i + 1] === '%')) { re += raw[i + 1] === '_' ? '_' : '%'; i++; continue; }
    if (ch === '%') re += '.*';
    else if (ch === '_') re += '.';
    else re += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  const rx = new RegExp('^' + re + '$', 'i');
  // 精确写系统库名的授权由上一条规则单独报告，这里只报“通配符意外覆盖系统库”
  return SYSTEM_SCHEMAS.some((name) => rx.test(name) && raw.toLowerCase() !== name);
}

// 权限体检：这些权限会让 AI 看到别的会话的 SQL、日志或对象定义（字段密钥可能在里面）。
function grantWarnings(grants) {
  const warnings = [];
  const lines = grants.map(String);
  const text = lines.join('\n');
  const privPart = (l) => (l.match(/^GRANT\s+(.+?)\s+ON\s/i) || [])[1] || '';
  const onPart = (l) => (l.match(/\sON\s+(\S+)\s+TO\s/i) || [])[1] || '';
  const realGrants = lines.filter((l) => / ON /i.test(l) && !/^GRANT\s+USAGE\s+ON\s/i.test(l));
  const globalBeyondProcess = realGrants.some((l) => /^`?\*`?\.`?\*`?$/.test(onPart(l)) &&
    privPart(l).split(',').map((x) => x.trim().toUpperCase()).some((x) => x && x !== 'PROCESS'));
  if (globalBeyondProcess) warnings.push('账号有全局（*.*）数据权限，范围过大。');
  if (realGrants.some((l) => /\b(PROCESS|SUPER)\b/i.test(privPart(l)))) warnings.push('账号有 PROCESS/SUPER 权限，可以看到其它连接正在执行的 SQL（其中可能带字段密钥原文）。');
  if (realGrants.some((l) => /^`?(performance_schema|sys|mysql)`?\./i.test(onPart(l)))) {
    warnings.push('账号能读 performance_schema / sys / mysql 库（或其中的表），可以翻到历史 SQL 和日志（其中可能带字段密钥原文）。');
  }
  // 库名里未转义的 % 和 _ 是通配符：按 MySQL 规则判断它是否会匹配到系统库
  if (realGrants.some((l) => grantPatternHitsSystem(onPart(l).split('.')[0]))) {
    warnings.push('账号有通配库名授权，范围会覆盖 mysql / sys / performance_schema 等系统库，请收窄。');
  }
  if (realGrants.some((l) => /ALL PRIVILEGES|SHOW VIEW|SHOW_ROUTINE|TRIGGER|\bEVENT\b|CREATE ROUTINE|ALTER ROUTINE/i.test(privPart(l)))) {
    warnings.push('账号能查看或创建视图、存储过程、触发器、事件；如果它们的定义里写了密钥，AI 可以读到。');
  }
  if (lines.some((l) => /^GRANT\s+`[^`]+`@`[^`]+`\s+TO\s/i.test(l))) {
    warnings.push('账号通过角色获得权限，这里看不到角色里的具体权限，请到数据库里确认角色范围。');
  }
  return warnings;
}

async function ping(request) {
  return withConnection(request, async (c, conn) => {
    const [info] = await runSimple(c, 'SELECT VERSION() AS version, DATABASE() AS db, CURRENT_USER() AS account');
    let grants = [];
    try {
      const g = await runSimple(c, 'SHOW GRANTS');
      // 旧版本 / MariaDB 的 SHOW GRANTS 会带密码哈希，返回前去掉
      grants = g.map((r) => String(Object.values(r)[0]).replace(/IDENTIFIED\s+(BY\s+PASSWORD|WITH\s+\S+\s+(AS|USING))\s+'[^']*'/gi, 'IDENTIFIED BY <已隐藏>')).slice(0, 30);
    } catch { /* 部分托管库不允许 SHOW GRANTS */ }
    // 账号能否不验证旧密码就改自己的密码（MySQL 8.0.13+）；SHOW CREATE USER 含密码哈希，只在本地判断，不返回
    let requireCurrent;
    try {
      const [u] = await runSimple(c, 'SHOW CREATE USER CURRENT_USER()');
      const ddl = String(Object.values(u || {})[0] || '');
      if (/PASSWORD REQUIRE CURRENT DEFAULT/i.test(ddl)) {
        const [g2] = await runSimple(c, 'SELECT @@GLOBAL.password_require_current AS v');
        requireCurrent = Number(g2 && g2.v) === 1;
      } else if (/PASSWORD REQUIRE CURRENT OPTIONAL/i.test(ddl)) requireCurrent = false;
      else if (/PASSWORD REQUIRE CURRENT/i.test(ddl)) requireCurrent = true;
    } catch { /* 旧版本不支持 */ }
    return {
      connected: true,
      server: `${conn.host}:${conn.port}`,
      version: info.version,
      database: info.db,
      account: info.account,
      tls: conn.sslMode !== 'off',
      grants,
      warnings: (() => {
        const w = grants.length ? grantWarnings(grants) : [];
        if (requireCurrent === false) w.push('账号没有开启 PASSWORD REQUIRE CURRENT：任何能用这个账号执行 SQL 的程序都能不验证旧密码就改掉密码。建议数据库管理员执行 ALTER USER … PASSWORD REQUIRE CURRENT。');
        return w.length ? w : undefined;
      })(),
      reminder: '如果这个账号也被业务系统使用，AI 不需要 PROCESS 权限也能看到业务正在执行的 SQL，建议给 AI 单独建账号，并给账号开启 PASSWORD REQUIRE CURRENT。',
      encryptedColumns: conn.encrypted.map((r) => (r.table ? `${r.table}.${r.column}` : r.column)),
    };
  });
}

// ---------- 表结构 + 数据字典 ----------

const SCHEMA_LIST_LIMIT = 1000;

function qid(name) {
  return '`' + String(name).replace(/`/g, '``') + '`';
}

// 库里的注释：空串和视图固定的 'VIEW' 都当作没有注释。
function cleanComment(text, isView) {
  const s = String(text || '').trim();
  if (!s || (isView && s === 'VIEW')) return undefined;
  return s;
}

function likePattern(pattern) {
  return '%' + String(pattern).replace(/[\\%_]/g, (m) => '\\' + m) + '%';
}

function guideKey(db, table, column) {
  return [db, table, column || ''].map((x) => String(x).toLowerCase()).join('\u0000');
}

// 读数据字典。读取失败不影响表结构结果，只返回一句提示。
async function loadGuide(c, conn, dbs, table) {
  const empty = { notes: new Map(), registered: new Set(), warning: undefined };
  if (!conn.guideTable) return empty;
  const g = conn.guideTable;
  try {
    const where = ['db_name IN (' + dbs.map(() => '?').join(',') + ')'];
    const values = dbs.slice();
    if (table) { where.push('table_name = ?'); values.push(table); }
    const rows = await runSimple(c,
      `SELECT db_name, table_name, column_name, cn_name, note, pitfall, verified_at
         FROM ${qid(g.db)}.${qid(g.table)}
        WHERE ${where.join(' AND ')}
        LIMIT 20000`, values);
    const notes = new Map();
    const registered = new Set();
    for (const r of rows) {
      const col = r.column_name || '';
      notes.set(guideKey(r.db_name, r.table_name, col), {
        cnName: r.cn_name || undefined,
        note: r.note || undefined,
        pitfall: r.pitfall || undefined,
        verifiedAt: r.verified_at ? String(r.verified_at).slice(0, 10) : undefined,
      });
      if (!col) registered.add(guideKey(r.db_name, r.table_name));
    }
    return { notes, registered, warning: undefined };
  } catch (err) {
    return { ...empty, warning: `数据字典 ${g.db}.${g.table} 读取失败（${String((err && err.message) || err).slice(0, 200)}），下面只有库里的注释。` };
  }
}

function allowedDatabases(conn) {
  return [conn.database, ...conn.extraDatabases];
}

function resolveDatabase(conn, name) {
  const want = String(name || '').trim().replace(/`/g, '');
  const hit = allowedDatabases(conn).find((d) => d.toLowerCase() === want.toLowerCase());
  if (!hit) {
    const extra = conn.extraDatabases.length ? '，以及额外配置的 ' + conn.extraDatabases.join('、') : '';
    throw new UserError(`不能查看库「${want}」：mysql_schema 只能查看默认库 ${conn.database}${extra}。需要的话请在插件设置的连接信息里把它加到「额外可查看的库」。`);
  }
  return hit;
}

async function listTables(c, db, pattern) {
  const where = ['TABLE_SCHEMA = ?'];
  const values = [db];
  if (pattern) { where.push('TABLE_NAME LIKE ?'); values.push(likePattern(pattern)); }
  return runSimple(c,
    `SELECT TABLE_NAME AS name, TABLE_TYPE AS type, ENGINE AS engine, TABLE_ROWS AS approxRows,
            TABLE_COMMENT AS comment, CREATE_TIME AS createTime
       FROM information_schema.TABLES
      WHERE ${where.join(' AND ')}
      ORDER BY TABLE_NAME
      LIMIT ${SCHEMA_LIST_LIMIT + 1}`, values);
}

function shapeTableRow(r, db, conn, guide, withCreateTime) {
  const isView = r.type === 'VIEW';
  const n = guide.notes.get(guideKey(db, r.name)) || {};
  return {
    name: db === conn.database ? r.name : `${db}.${r.name}`,
    type: isView ? 'VIEW' : undefined,
    approxRows: isView ? undefined : r.approxRows,
    comment: n.cnName || cleanComment(r.comment, isView),
    note: n.note,
    hasPitfall: n.pitfall ? true : undefined,
    registered: conn.guideTable && db !== conn.database ? guide.registered.has(guideKey(db, r.name)) : undefined,
    createTime: withCreateTime ? r.createTime || undefined : undefined,
  };
}

async function schemaList(c, conn, database, pattern) {
  const guideOn = Boolean(conn.guideTable);
  // 指定了库：列出这个库的全部表（不管是否登记），按建表时间从新到旧，方便找新建的表。
  if (database) {
    const db = resolveDatabase(conn, database);
    const guide = await loadGuide(c, conn, [db]);
    const rows = await listTables(c, db, pattern);
    const truncated = rows.length > SCHEMA_LIST_LIMIT;
    const list = rows.slice(0, SCHEMA_LIST_LIMIT)
      .sort((a, b) => String(b.createTime || '').localeCompare(String(a.createTime || '')))
      .map((r) => shapeTableRow(r, db, conn, guide, true));
    const hints = [];
    if (guideOn && db !== conn.database) hints.push('registered=false 的表没有在数据字典里登记，可能是临时表或已过期，使用前先确认来源。要长期使用的表可以用 mysql_dictionary 登记。');
    if (truncated) hints.push(`超过 ${SCHEMA_LIST_LIMIT} 张，只返回了前 ${SCHEMA_LIST_LIMIT} 张，请用 pattern 按名称筛选。`);
    if (guide.warning) hints.push(guide.warning);
    return { kind: 'tables', database: db, count: list.length, truncated: truncated || undefined, hints: hints.length ? hints : undefined, tables: list };
  }

  // 默认：默认库全部表 + 额外库里登记过的表（没配置数据字典时额外库全部列出）。
  const dbs = allowedDatabases(conn);
  const guide = await loadGuide(c, conn, dbs);
  const tables = [];
  const summary = [];
  let truncated = false;
  for (const db of dbs) {
    const rows = await listTables(c, db, pattern);
    if (rows.length > SCHEMA_LIST_LIMIT) truncated = true;
    const all = rows.slice(0, SCHEMA_LIST_LIMIT);
    const onlyRegistered = guideOn && db !== conn.database;
    const shown = onlyRegistered ? all.filter((r) => guide.registered.has(guideKey(db, r.name))) : all;
    for (const r of shown) tables.push(shapeTableRow(r, db, conn, guide, false));
    summary.push({ db, shown: shown.length, total: all.length, onlyRegistered });
  }
  const hints = [];
  for (const s of summary) {
    if (!s.onlyRegistered) {
      hints.push(`${s.db}：${pattern ? '名称匹配的表' : '全部表'}都已列出。`);
    } else if (s.total > s.shown) {
      hints.push(`${s.db}：只列出在数据字典里登记过的表，库里还有未登记的表（多为临时表）没有列出，不代表库里只有这些表。要看全部：database="${s.db}"；按名称找：pattern="关键词"。未登记的表可能已过期，使用前先确认来源。`);
    } else {
      hints.push(`${s.db}：${pattern ? '名称匹配的表' : '全部表'}都已登记并列出。`);
    }
  }
  if (guideOn) hints.push('comment 优先取数据字典里的中文名；hasPitfall=true 的表有已知的坑，传 table 查看详情。登记新表或修改说明用 mysql_dictionary。');
  if (truncated) hints.push(`有的库超过 ${SCHEMA_LIST_LIMIT} 张表，只列出了前 ${SCHEMA_LIST_LIMIT} 张，请用 pattern 按名称筛选。`);
  if (guide.warning) hints.push(guide.warning);
  const encList = conn.encrypted.map((r) => (r.table ? `${r.table}.${r.column}` : `*.${r.column}`));
  return {
    kind: 'tables',
    count: tables.length,
    hints,
    encryptedColumns: encList.length ? encList : undefined,
    tables,
  };
}

// 解析 table 参数：「表名」先找默认库，找不到再找额外库；「库名.表名」只允许默认库和额外库。
async function locateTable(c, conn, raw) {
  const s = String(raw).trim().replace(/`/g, '');
  const dot = s.indexOf('.');
  if (dot > 0) {
    const db = resolveDatabase(conn, s.slice(0, dot));
    return { db, table: s.slice(dot + 1) };
  }
  const dbs = allowedDatabases(conn);
  const rows = await runSimple(c,
    `SELECT TABLE_SCHEMA AS db FROM information_schema.TABLES
      WHERE TABLE_NAME = ? AND TABLE_SCHEMA IN (${dbs.map(() => '?').join(',')})`, [s, ...dbs]);
  const found = rows.map((r) => r.db);
  if (found.some((d) => d === conn.database) || found.length === 0) return { db: conn.database, table: s, alsoIn: found.filter((d) => d !== conn.database) };
  return { db: found[0], table: s, alsoIn: found.slice(1) };
}

async function schemaTable(c, conn, rawTable) {
  const { db, table, alsoIn } = await locateTable(c, conn, rawTable);
  const [info] = await runSimple(c,
    `SELECT TABLE_TYPE AS type, TABLE_ROWS AS approxRows, TABLE_COMMENT AS comment, CREATE_TIME AS createTime
       FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?`, [db, table]);
  if (!info) {
    const where = db === conn.database ? '当前数据库' : `库 ${db}`;
    throw new UserError(`${where}里没有找到表「${table}」。可以先不带 table 调用 mysql_schema 查看表清单，或用 pattern 按名称查找。`);
  }
  const columns = await runSimple(c,
    `SELECT COLUMN_NAME AS name, COLUMN_TYPE AS type, IS_NULLABLE AS nullable,
            COLUMN_KEY AS \`key\`, COLUMN_DEFAULT AS \`default\`, EXTRA AS extra, COLUMN_COMMENT AS comment
       FROM information_schema.COLUMNS
      WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
      ORDER BY ORDINAL_POSITION`, [db, table]);
  const idx = await runSimple(c,
    `SELECT INDEX_NAME AS name, NON_UNIQUE AS nonUnique,
            GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS columns
       FROM information_schema.STATISTICS
      WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
      GROUP BY INDEX_NAME, NON_UNIQUE`, [db, table]);
  const guide = await loadGuide(c, conn, [db], table);
  const isView = info.type === 'VIEW';
  const t = guide.notes.get(guideKey(db, table)) || {};
  const registered = conn.guideTable && db !== conn.database ? guide.registered.has(guideKey(db, table)) : undefined;
  const hints = [];
  if (conn.guideTable && registered === false && db !== conn.database) {
    hints.push(`这张表没有在数据字典里登记，可能是临时表或已过期（建表时间 ${info.createTime || '未知'}），使用前先确认来源。如果是要长期使用的表，可以用 mysql_dictionary 登记。`);
  }
  if (alsoIn && alsoIn.length) hints.push(`库 ${alsoIn.join('、')} 里也有同名表，这里返回的是 ${db} 的；要看别的库请写成「库名.表名」。`);
  if (guide.warning) hints.push(guide.warning);
  return {
    kind: 'table',
    database: db,
    table,
    type: isView ? 'VIEW' : undefined,
    approxRows: isView ? undefined : info.approxRows,
    comment: t.cnName || cleanComment(info.comment, isView),
    note: t.note,
    pitfall: t.pitfall,
    verifiedAt: t.verifiedAt,
    registered,
    createTime: db !== conn.database ? info.createTime || undefined : undefined,
    hints: hints.length ? hints : undefined,
    columns: columns.map((r) => {
      const n = guide.notes.get(guideKey(db, table, r.name)) || {};
      return {
        name: r.name,
        type: r.type,
        nullable: r.nullable,
        key: r.key || undefined,
        default: r.default,
        extra: r.extra || undefined,
        comment: n.cnName || cleanComment(r.comment, false),
        note: n.note,
        pitfall: n.pitfall,
        encrypted: ruleMatches(conn.encrypted, conn, db, table, r.name) ? true : undefined,
      };
    }),
    indexes: idx.map((r) => ({ name: r.name, unique: Number(r.nonUnique) === 0, columns: String(r.columns).split(',') })),
  };
}

async function schema(request) {
  const p = request.params || {};
  const table = p.table ? String(p.table).trim() : '';
  const database = p.database ? String(p.database).trim() : '';
  const pattern = p.pattern ? String(p.pattern).trim().slice(0, 64) : '';
  return withConnection(request, async (c, conn) => {
    if (table) return schemaTable(c, conn, table);
    return schemaList(c, conn, database, pattern);
  });
}

// ---------- 登记 / 更新数据字典 ----------

const DICT_LIMITS = { cn_name: 100, note: 2000, pitfall: 2000 };

async function dictionary(request) {
  const p = request.params || {};
  const action = p.action === 'remove' ? 'remove' : 'set';
  const rawTable = p.table ? String(p.table).trim() : '';
  const column = p.column ? String(p.column).trim().replace(/`/g, '') : '';
  if (!rawTable) throw new UserError('请传 table（表名或「库名.表名」）。');
  if (column && !IDENT.test(column)) throw new UserError('column 字段名格式不对。');
  const fields = {};
  for (const k of Object.keys(DICT_LIMITS)) {
    if (p[k] === undefined || p[k] === null) continue;
    const v = String(p[k]).trim();
    if (v.length > DICT_LIMITS[k]) throw new UserError(`${k} 太长了（上限 ${DICT_LIMITS[k]} 字），请精简；表级 note 只写一句话。`);
    fields[k] = v; // 空字符串表示清空
  }
  if (action === 'set' && Object.keys(fields).length === 0) {
    throw new UserError('登记时至少要给 cn_name、note、pitfall 中的一项。');
  }
  return withConnection(request, async (c, conn) => {
    if (!conn.guideTable) {
      throw new UserError('还没有配置数据字典：请在插件设置的连接信息里填写「数据字典（库名.表名）」，并按插件说明建好这张表。', 'NOT_CONFIGURED');
    }
    const g = conn.guideTable;
    const { db, table } = await locateTable(c, conn, rawTable);
    const where = `${qid(g.db)}.${qid(g.table)}`;
    if (action === 'remove') {
      // 不带 column：取消这张表的全部登记（表级和字段级）；带 column：只删这个字段的说明。
      const sql = column
        ? `DELETE FROM ${where} WHERE db_name = ? AND table_name = ? AND column_name = ?`
        : `DELETE FROM ${where} WHERE db_name = ? AND table_name = ?`;
      const r = await runSimple(c, sql, column ? [db, table, column] : [db, table], WRITE_TIMEOUT_MS);
      return { kind: 'dictionary', action, database: db, table, column: column || undefined, removedRows: r.affectedRows };
    }
    const [exists] = await runSimple(c,
      'SELECT 1 AS ok FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?', [db, table]);
    if (!exists) throw new UserError(`库 ${db} 里没有表「${table}」，请先用 mysql_schema 确认表名。`);
    if (column) {
      const [col] = await runSimple(c,
        'SELECT 1 AS ok FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [db, table, column]);
      if (!col) throw new UserError(`表 ${db}.${table} 里没有字段「${column}」，请先用 mysql_schema 确认字段名。`);
    }
    // 只覆盖本次给出的项；空字符串清空为 NULL；复核日期更新为今天。
    const val = (k) => (k in fields ? (fields[k] === '' ? null : fields[k]) : null);
    const has = (k) => (k in fields ? 1 : 0);
    await runSimple(c,
      `INSERT INTO ${where} (db_name, table_name, column_name, cn_name, note, pitfall, verified_at)
       VALUES (?, ?, ?, ?, ?, ?, CURDATE())
       ON DUPLICATE KEY UPDATE
         cn_name = IF(?, ?, cn_name),
         note = IF(?, ?, note),
         pitfall = IF(?, ?, pitfall),
         verified_at = CURDATE()`,
      [db, table, column, val('cn_name'), val('note'), val('pitfall'),
        has('cn_name'), val('cn_name'), has('note'), val('note'), has('pitfall'), val('pitfall')],
      WRITE_TIMEOUT_MS);
    const [row] = await runSimple(c,
      `SELECT cn_name, note, pitfall, verified_at FROM ${where} WHERE db_name = ? AND table_name = ? AND column_name = ?`,
      [db, table, column]);
    return {
      kind: 'dictionary',
      action,
      database: db,
      table,
      column: column || undefined,
      saved: row ? {
        cnName: row.cn_name || undefined,
        note: row.note || undefined,
        pitfall: row.pitfall || undefined,
        verifiedAt: row.verified_at ? String(row.verified_at).slice(0, 10) : undefined,
      } : undefined,
      hint: column || db === conn.database ? undefined : '这张表已登记，之后不带参数调用 mysql_schema 就能在表清单里看到它。',
    };
  }, 'write');
}

async function query(request) {
  const sql = request.params && request.params.sql;
  assertSqlShape(sql);
  assertReadOnly(sql);
  const values = readValues(request.params);
  const encIdx = readEncryptParams(request.params, values);
  const maxRows = readMaxRows(request.params);
  return withConnection(request, async (c, conn) => {
    const crypt = await prepareCrypt(c, conn, request, encIdx.length > 0);
    const bound = encIdx.length ? applyEncryptParams(values, encIdx, crypt.cipher) : values;
    try { await runSimple(c, `SET SESSION max_execution_time = ${READ_TIMEOUT_MS}`); } catch { /* MariaDB 等不支持时忽略 */ }
    // 第二道保险：在只读事务里执行，任何写入都会被 MySQL 拒绝。
    await runSimple(c, 'START TRANSACTION READ ONLY');
    const r = await streamRows(c, sql, bound, maxRows, READ_TIMEOUT_MS, crypt, conn, true);
    if (!r.truncated) {
      try { await runSimple(c, 'ROLLBACK'); } catch { /* 连接随后关闭 */ }
    }
    return shapeRowResult(r, maxRows);
  }, 'read');
}

// 改密码、建账号、授权等会让 AI 获得或改变数据库凭证，一律拒绝。
const ACCOUNT_STATEMENT = /\b(ALTER|CREATE|DROP|RENAME)\s+USER\b|^\s*\(*\s*SET\s+(PASSWORD|DEFAULT\s+ROLE|ROLE)\b|\bGRANT\b|\bREVOKE\b|\bIDENTIFIED\s+(BY|WITH)\b|\b(CREATE|DROP)\s+ROLE\b|\bFLUSH\s+PRIVILEGES\b/i;
// 过程体里任意位置的 SET PASSWORD / SET ROLE 也拦下（上面那条只看语句开头）。
const ACCOUNT_STATEMENT_IN_BODY = /\bSET\s+(PASSWORD|DEFAULT\s+ROLE|ROLE)\b/i;
// 允许过程体带分号的语句：CREATE / ALTER [DEFINER=…] EVENT | PROCEDURE | FUNCTION | TRIGGER。
// 输入是 stripComments 之后的文本，引号里的内容已被清空成 `` / '' / ""。
const COMPOUND_DDL = /^(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER)\s+(?:DEFINER\s*=\s*(?:CURRENT_USER(?:\s*\(\s*\))?|(?:``|''|""|[\w.$-]+)(?:\s*@\s*(?:``|''|""|[\w.%$-]+))?)\s+)?(?:SQL\s+SECURITY\s+(?:DEFINER|INVOKER)\s+)?(?:AGGREGATE\s+)?(?:EVENT|PROCEDURE|FUNCTION|TRIGGER)\b/i;

async function execute(request) {
  const sql = request.params && request.params.sql;
  assertSqlShape(sql);
  const values = readValues(request.params);
  const encIdx = readEncryptParams(request.params, values);
  if (/\/\*[!+]/.test(sql)) throw new UserError('不允许使用 /*! ... */ 这类可执行注释，请去掉后重试。');
  const body = stripComments(sql).trim().replace(/;\s*$/, '');
  if (/^DELIMITER\b/i.test(body)) {
    throw new UserError('DELIMITER 是 mysql 命令行客户端的写法，这里不需要：直接写 CREATE … BEGIN … END（过程体内照常用分号），去掉 DELIMITER 行和结尾的 $$ 或 // 后重试。');
  }
  // 建事件、存储过程、函数、触发器时，过程体（BEGIN … END）里本来就有分号，整段仍是一条语句；
  // 连接关闭了 multipleStatements，服务器只会把它当一条语句解析，后面夹带别的语句会直接报语法错误。
  const compound = COMPOUND_DDL.test(body);
  if (!compound && body.includes(';')) throw new UserError('一次只能执行一条 SQL，请拆开分别调用。（建事件、存储过程、函数、触发器时，BEGIN … END 里可以有分号。）');
  if (ACCOUNT_STATEMENT.test(body) || (compound && ACCOUNT_STATEMENT_IN_BODY.test(body))) {
    throw new UserError('插件不允许执行账号和权限管理语句（ALTER/CREATE/DROP/RENAME USER、SET PASSWORD、GRANT、REVOKE、角色管理等），这类操作请由数据库管理员处理。如果只是列名或表名恰好叫 user、grant 等，请给它加上反引号（如 `user`）后重试。', 'FORBIDDEN_STATEMENT');
  }
  return withConnection(request, async (c, conn) => {
    const crypt = await prepareCrypt(c, conn, request, encIdx.length > 0);
    const bound = encIdx.length ? applyEncryptParams(values, encIdx, crypt.cipher) : values;
    const r = await streamRows(c, sql, bound, DEFAULT_MAX_ROWS, WRITE_TIMEOUT_MS, crypt, conn, false);
    const out = shapeRowResult(r, DEFAULT_MAX_ROWS);
    if (encIdx.length) out.encryptedParams = encIdx;
    return out;
  }, 'write');
}

function maskSample(text) {
  const s = String(text);
  if (s.length <= 2) return '*'.repeat(s.length);
  if (s.length <= 6) return s[0] + '*'.repeat(s.length - 2) + s[s.length - 1];
  return s.slice(0, 3) + '*'.repeat(Math.max(4, s.length - 5)) + s.slice(-2);
}

const IDENT = /^[A-Za-z0-9_$\u0080-￿-]{1,64}$/;

// 设置页「测试解密」：每个「表名.字段名」取一条非空值试解密，只回打码后的样例。
async function decryptCheck(request) {
  return withConnection(request, async (c, conn) => {
    const keyText = secretOf(request, FIELD_KEY_SECRET);
    if (!keyText) throw new UserError('还没有保存字段解密密钥。', 'NOT_CONFIGURED');
    const tableRules = conn.encrypted.filter((r) => r.table);
    if (!tableRules.length) throw new UserError('请先在「加密字段」里按「表名.字段名」填写至少一个字段。', 'NOT_CONFIGURED');
    const cipher = await makeFieldCipher(c, keyText, conn.b64Style);
    const results = [];
    let sawWrapped = false;
    let sawLongUnwrapped = false;
    for (const r of tableRules.slice(0, 10)) {
      const name = `${r.table}.${r.column}`;
      if (!IDENT.test(r.table) || !IDENT.test(r.column)) { results.push({ column: name, ok: false, message: '表名或字段名格式不对' }); continue; }
      try {
        // 取前 200 条里最长的一条做样本（不排序全表，避免大表全扫）
        const sample = await runSimple(c,
          `SELECT \`${r.column}\` AS v FROM \`${r.table}\` WHERE \`${r.column}\` IS NOT NULL AND \`${r.column}\` <> '' LIMIT 200`);
        const rows = sample.length ? [sample.reduce((a, b) => (String(b.v).length > String(a.v).length ? b : a))] : [];
        if (rows.length) {
          const raw = String(rows[0].v);
          if (/[\r\n]/.test(raw)) sawWrapped = true;
          else if (raw.length > 76) sawLongUnwrapped = true;
        }
        if (!rows.length) { results.push({ column: name, ok: true, message: '表里没有非空数据，无法验证' }); continue; }
        const d = cipher.decrypt(rows[0].v);
        results.push(d.ok
          ? { column: name, ok: true, sample: maskSample(d.value) }
          : { column: name, ok: false, message: '解密失败：密钥不对，或这一列不是用 AES_ENCRYPT 加密后再 TO_BASE64 的' });
      } catch (err) {
        results.push({ column: name, ok: false, message: String((err && (err.sqlMessage || err.message)) || err) });
      }
    }
    let base64Format;
    if (sawWrapped) base64Format = 'mysql';
    else if (sawLongUnwrapped) base64Format = 'plain';
    return { mode: cipher.mode, results, base64Format, base64Configured: conn.b64Style };
  });
}

// ---------- 导出到文件（给 pandas 等本地脚本用，数据不经过对话）----------

const EXPORT_MAX_ROWS = 20000000;
const DEFAULT_EXPORT_TIMEOUT_MINUTES = 120;
const MAX_EXPORT_TIMEOUT_MINUTES = 240;
const DEFAULT_EXPORT_WAIT_SECONDS = 45;
const MAX_EXPORT_WAIT_SECONDS = 100;
const MAX_CONCURRENT_EXPORTS = 4;
const EXPORT_JOB_TTL_MS = 2 * 60 * 60 * 1000;
const PROGRESS_EVERY_MS = 15000;
const pendingExportAborts = new Map(); // 首次调用建连阶段：exportId -> abort()
const exportJobs = new Map(); // jobId -> job
const callIdToJobId = new Map(); // 首次调用 exportId -> jobId
const activeTempPaths = new Set(); // 正在写入的 .part 绝对路径，防误清理

const T = mysql.Types;
const INT_TYPES = new Set([T.TINY, T.SHORT, T.LONG, T.INT24, T.LONGLONG, T.YEAR]);
const FLOAT_TYPES = new Set([T.FLOAT, T.DOUBLE]);
const DECIMAL_TYPES = new Set([T.DECIMAL, T.NEWDECIMAL]);
const DATETIME_TYPES = new Set([T.DATE, T.NEWDATE, T.DATETIME, T.TIMESTAMP]);

function pandasType(field, encrypted) {
  if (encrypted) return 'str';
  const t = field.columnType;
  if (t === T.LONGLONG && (field.flags & UNSIGNED_FLAG)) return 'UInt64'; // BIGINT UNSIGNED 超出 Int64
  if (INT_TYPES.has(t)) return 'Int64';
  if (FLOAT_TYPES.has(t)) return 'float64';
  if (DECIMAL_TYPES.has(t)) return 'str'; // 金额等精确小数按文本读，需要时再转 Decimal / float
  if (DATETIME_TYPES.has(t)) return 'datetime';
  return 'str';
}

const NUMERIC_TEXT = /^[+-]?(\d+(\.\d*)?|\.\d+)(e[+-]?\d+)?$/i;

function csvField(value, excelSafe) {
  if (value === null || value === undefined) return '';
  let s;
  if (Buffer.isBuffer(value)) s = '0x' + value.toString('hex');
  else if (typeof value === 'object') s = JSON.stringify(value);
  else s = String(value);
  if (excelSafe && typeof value === 'string' && /^[=+\-@\t\r]/.test(s) && !NUMERIC_TEXT.test(s)) s = "'" + s; // 防 Excel 公式注入，数字不动
  return /[",\r\n]/.test(s) || /^\s|\s$/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// ---------- Parquet ----------
// 按列缓存，攒够一个行组就编码写盘（同步写，内存只占一个行组）。
// 类型尽量和 CSV 的 pandas 读法一致：整数 → INT64，浮点 → DOUBLE，日期时间 → 不带时区的 TIMESTAMP(微秒)，
// DECIMAL 和加密字段 → 文本，二进制列 → 原始字节。NULL 和空字符串在 Parquet 里是区分开的。

const PARQUET_GROUP_ROWS = 50000;
const PARQUET_GROUP_BYTES = 32 * 1024 * 1024; // 估算值，宽文本列时提前写一个行组，控制内存与单次编码耗时
const BINARY_TYPES = new Set([T.STRING, T.VAR_STRING, T.VARCHAR, T.BLOB, T.TINY_BLOB, T.MEDIUM_BLOB, T.LONG_BLOB, T.BIT, T.GEOMETRY]);
const BINARY_CHARSET = 63;
const MYSQL_DATETIME = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?)?$/;

function parquetKind(field, encrypted) {
  if (encrypted) return 'string';
  const t = field.columnType;
  if (t === T.LONGLONG && (field.flags & UNSIGNED_FLAG)) return 'uint64';
  if (INT_TYPES.has(t)) return 'int64';
  if (FLOAT_TYPES.has(t)) return 'double';
  if (DECIMAL_TYPES.has(t)) return 'string';
  if (DATETIME_TYPES.has(t)) return 'timestamp';
  if (BINARY_TYPES.has(t) && field.characterSet === BINARY_CHARSET) return 'binary';
  return 'string';
}

function parquetSchemaElement(name, kind) {
  const base = { name, repetition_type: 'OPTIONAL' };
  switch (kind) {
    case 'int64': return { ...base, type: 'INT64' };
    case 'uint64': return { ...base, type: 'INT64', converted_type: 'UINT_64' };
    case 'double': return { ...base, type: 'DOUBLE' };
    case 'timestamp': return { ...base, type: 'INT64', logical_type: { type: 'TIMESTAMP', isAdjustedToUTC: false, unit: 'MICROS' } };
    case 'binary': return { ...base, type: 'BYTE_ARRAY' };
    default: return { ...base, type: 'BYTE_ARRAY', converted_type: 'UTF8' };
  }
}

// MySQL 的日期/时间文本 → 微秒（按“墙上时间”存，不做时区换算）。识别不了（含零日期）返回 null。
function mysqlDateToMicros(s) {
  const m = MYSQL_DATETIME.exec(s);
  if (!m) return null;
  const y = +m[1]; const mo = +m[2]; const d = +m[3];
  const h = +(m[4] || 0); const mi = +(m[5] || 0); const se = +(m[6] || 0);
  if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || se > 59) return null;
  const dt = new Date(0);
  dt.setUTCFullYear(y, mo - 1, d); // 不用 Date.UTC：它会把 0~99 年当成 1900 年代
  dt.setUTCHours(h, mi, se, 0);
  if (dt.getUTCDate() !== d || dt.getUTCMonth() !== mo - 1) return null; // 2 月 30 日之类
  return BigInt(dt.getTime()) * 1000n + BigInt((m[7] || '').padEnd(6, '0'));
}

function textValue(v) {
  if (typeof v === 'string') return v;
  if (Buffer.isBuffer(v)) return '0x' + v.toString('hex');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

// 把 ByteWriter 的缓冲区写到已打开的文件句柄。ParquetWriter 在每个数据页、每列、每个行组之后都会调用 flush。
class FdWriter extends ByteWriter {
  constructor(fd) {
    super(1 << 20);
    this.fd = fd;
  }
  flush() {
    const bytes = new Uint8Array(this.buffer, 0, this.index);
    let off = 0;
    while (off < bytes.length) off += fs.writeSync(this.fd, bytes, off, bytes.length - off);
    this.index = 0;
  }
  finish() { this.flush(); }
}

function createParquetSink(fd, names, kinds) {
  const writer = new ParquetWriter({
    writer: new FdWriter(fd),
    schema: [{ name: 'root', num_children: names.length }, ...names.map((n, i) => parquetSchemaElement(n, kinds[i]))],
    createdBy: 'cindy mysql-vault',
  });
  let cols = names.map(() => []);
  let buffered = 0;
  let bytes = 0;
  let badDates = 0;
  const convert = kinds.map((kind) => {
    switch (kind) {
      case 'int64':
      case 'uint64': return (v) => (typeof v === 'bigint' ? v : BigInt(typeof v === 'number' ? Math.trunc(v) : String(v)));
      case 'double': return (v) => Number(v);
      case 'timestamp': return (v) => {
        const r = v instanceof Date ? BigInt(v.getTime()) * 1000n : mysqlDateToMicros(String(v));
        if (r === null) badDates++;
        return r;
      };
      case 'binary': return (v) => (Buffer.isBuffer(v) ? v : Buffer.from(textValue(v), 'utf8'));
      default: return textValue;
    }
  });
  const flushGroup = () => {
    if (!buffered) return;
    writer.write({ columnData: names.map((name, i) => ({ name, data: cols[i] })), rowGroupSize: buffered });
    cols = names.map(() => []);
    buffered = 0;
    bytes = 0;
  };
  return {
    push(row) {
      for (let i = 0; i < row.length; i++) {
        const v = row[i];
        if (v === null || v === undefined) { cols[i].push(null); bytes += 1; continue; }
        const c = convert[i](v);
        cols[i].push(c);
        bytes += typeof c === 'string' ? c.length * 2 : c && c.length !== undefined ? c.length : 8;
      }
      buffered++;
      if (buffered >= PARQUET_GROUP_ROWS || bytes >= PARQUET_GROUP_BYTES) {
        flushGroup();
        return true;
      }
      return false;
    },
    finish() {
      flushGroup();
      writer.finish();
    },
    get badDates() { return badDates; },
  };
}

function parquetPandasType(kind, field, encrypted) {
  if (kind === 'binary') return 'bytes';
  if (kind === 'double') return 'Float64';
  return pandasType(field, encrypted);
}

function safeFileName(name) {
  let base = String(name || '').trim().replace(/\.(csv\.gz|csv|parquet|gz)$/i, '');
  base = base.replace(/[^\p{L}\p{N}_.-]+/gu, '_').replace(/^[._-]+/, '').slice(0, 80);
  if (!base) {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    base = `export-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  }
  return base;
}

// 原子占位：用 O_EXCL 创建 .part（已存在或是符号链接都会失败），权限只给自己。
function claimTemp(dir, base, ext) {
  for (let i = 0; i < 1000; i++) {
    const name = i === 0 ? `${base}.${ext}` : `${base}-${i}.${ext}`;
    const full = path.join(dir, name);
    if (fs.existsSync(full)) continue;
    try {
      const fd = fs.openSync(full + '.part', 'wx', 0o600);
      return { name, full, tmp: full + '.part', fd, ext };
    } catch (err) {
      if (err.code === 'EEXIST') continue;
      throw err;
    }
  }
  throw new UserError('exports 目录里同名文件太多，请换一个文件名。');
}

// 不覆盖地把 .part 落成正式文件；目标被占用时顺延序号。
// 优先硬链接（原子、不覆盖）；文件系统不支持硬链接（exFAT、部分网络盘）时退回到 COPYFILE_EXCL 复制。
function finalizeTemp(dir, base, claimed) {
  let name = claimed.name;
  let full = claimed.full;
  try {
    for (let i = 0; i < 1000; i++) {
      try {
        try {
          fs.linkSync(claimed.tmp, full);
        } catch (err) {
          if (err.code === 'EEXIST') throw err;
          try {
            fs.copyFileSync(claimed.tmp, full, fs.constants.COPYFILE_EXCL);
            fs.chmodSync(full, 0o600);
          } catch (copyErr) {
            if (copyErr.code !== 'EEXIST') { try { fs.unlinkSync(full); } catch { /* ignore */ } }
            throw copyErr;
          }
        }
        return { name, full };
      } catch (err) {
        if (err.code !== 'EEXIST') throw err;
        name = `${base}-${Date.now()}-${i}${claimed.ext ? '.' + claimed.ext : path.extname(claimed.name)}`;
        full = path.join(dir, name);
      }
    }
    throw new UserError('无法保存导出文件，请换一个文件名。');
  } finally {
    try { fs.unlinkSync(claimed.tmp); } catch { /* ignore */ }
  }
}

// 清理一小时前遗留的 .part（进程被强制结束时可能留下），跳过当前仍在写入的导出临时文件。
function cleanStaleParts(dir) {
  try {
    const cutoff = Date.now() - 60 * 60 * 1000;
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith('.csv.part') && !f.endsWith('.parquet.part') && !f.endsWith('.gz.part') && !f.endsWith('.chunk.part')) continue;
      const full = path.join(dir, f);
      if (activeTempPaths.has(full)) continue;
      const st = fs.lstatSync(full);
      if (st.isFile() && st.mtimeMs < cutoff) fs.unlinkSync(full);
    }
  } catch { /* ignore */ }
}

// 确保 exports 是工作目录下真实存在的目录（不是指向别处的符号链接）。
function ensureExportDir(workdir) {
  const dir = path.join(workdir, 'exports');
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new UserError('工作目录里的 exports 不是普通文件夹（可能是指向别处的链接），为避免把数据写到别的位置，已停止导出。', 'EXPORT_DIR_INVALID');
  }
  try {
    fs.writeFileSync(path.join(dir, '.gitignore'), '# 导出的数据可能含明文敏感信息，不要提交到代码仓库\n*\n', { flag: 'wx' });
  } catch { /* 已存在就不动 */ }
  cleanStaleParts(dir);
  return dir;
}

function dedupeNames(names) {
  const used = new Set();
  return names.map((n) => {
    const key = String(n);
    let name = key;
    for (let k = 2; used.has(name); k++) name = `${key}_${k}`;
    used.add(name);
    return name;
  });
}

function sendProgress(exportId, rows) {
  if (!exportId) return;
  reply({ jsonrpc: '2.0', method: 'export/progress', params: { exportId, rows } });
}

function readWaitSeconds(params) {
  const raw = params && params.waitSeconds;
  if (raw === undefined || raw === null || raw === '') return DEFAULT_EXPORT_WAIT_SECONDS;
  const v = Number(raw);
  if (!Number.isFinite(v) || v < 0) {
    throw new UserError(`wait_seconds 必须是 0–${MAX_EXPORT_WAIT_SECONDS} 之间的数字。`);
  }
  return Math.min(MAX_EXPORT_WAIT_SECONDS, Math.floor(v));
}

function readTimeoutMinutes(params) {
  const raw = params && params.timeoutMinutes;
  if (raw === undefined || raw === null || raw === '') return DEFAULT_EXPORT_TIMEOUT_MINUTES;
  const v = Number(raw);
  if (!Number.isFinite(v) || v < 1) {
    throw new UserError(`timeout_minutes 必须是 1–${MAX_EXPORT_TIMEOUT_MINUTES} 之间的整数。`);
  }
  return Math.min(MAX_EXPORT_TIMEOUT_MINUTES, Math.floor(v));
}

function pruneExportJobs() {
  const now = Date.now();
  for (const [id, job] of exportJobs) {
    if (job.settled && job.finishedAt && now - job.finishedAt > EXPORT_JOB_TTL_MS) {
      exportJobs.delete(id);
      if (job.callId && callIdToJobId.get(job.callId) === id) callIdToJobId.delete(job.callId);
    }
  }
}

function runningExportJobs() {
  const list = [];
  for (const job of exportJobs.values()) {
    if (job.status === 'running') list.push(job);
  }
  return list;
}

function wakeJobWaiters(job) {
  const list = Array.from(job.waiters);
  job.waiters.clear();
  for (const fn of list) {
    try { fn(); } catch { /* ignore */ }
  }
}

function waitJob(job, waitMs, callId) {
  if (job.settled || waitMs <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      job.waiters.delete(finish);
      if (callId) job.progressCallIds.delete(callId);
      resolve();
    };
    const timer = setTimeout(finish, waitMs);
    job.waiters.add(finish);
    if (callId) job.progressCallIds.add(callId);
  });
}

function formatRunningPayload(job) {
  const elapsedSeconds = Math.max(0, Math.round((Date.now() - job.startedAt) / 1000));
  const rowsPerSecond = elapsedSeconds > 0 ? Math.round(job.rows / elapsedSeconds) : undefined;
  return {
    kind: 'export_running',
    job_id: job.id,
    status: 'running',
    format: job.format,
    rows: job.rows,
    elapsedSeconds,
    rowsPerSecond,
    timeoutMinutes: job.timeoutMinutes,
    note: `导出仍在后台进行，不会因工具超时中断。请调用 mysql_export_status(job_id="${job.id}") 继续等待完成或查看进度（默认最多等待 ${DEFAULT_EXPORT_WAIT_SECONDS} 秒），传 action:"cancel" 可取消。`,
  };
}

function formatCancelledPayload(job) {
  const endAt = job.finishedAt || Date.now();
  const elapsedSeconds = Math.max(0, Math.round((endAt - job.startedAt) / 1000));
  return {
    kind: 'export_cancelled',
    job_id: job.id,
    status: 'cancelled',
    format: job.format,
    rows: job.rows,
    elapsedSeconds,
    note: '导出已取消，未生成文件。',
  };
}

function jobSummary(job) {
  const endAt = job.finishedAt || Date.now();
  const elapsedSeconds = Math.max(0, Math.round((endAt - job.startedAt) / 1000));
  return {
    job_id: job.id,
    status: job.status,
    format: job.format,
    rows: job.rows,
    elapsedSeconds,
    file: job.result ? job.result.file : undefined,
    error: job.error ? job.error.message : undefined,
  };
}

// ---------- 分段并行导出 ----------
// 按 split_by 指定的整数列把结果切成一段段区间，多个连接同时拉取，再按区间顺序写进同一个文件。
// 每段先放内存，超过上限就落到 exports 目录里的临时文件（0600，结束即删），内存占用有上限。

const MAX_EXPORT_PARALLEL = 8;
const DEFAULT_SPLIT_PARALLEL = 4;
const SPLIT_START_WIDTH = 20000n;
const SPLIT_MAX_WIDTH = 1n << 50n;
const SPLIT_MIN_ROWS = 2000; // 一段少于这么多行，下一段区间加宽一倍
const SPLIT_MAX_ROWS = 20000; // 一段多于这么多行，下一段区间减半
const SPLIT_STRAGGLER_MS = 3000; // 一段拉取超过这么久（且明显慢于平均）时，由空闲连接重拉
const SPLIT_BATCH_ROWS = 1000;
const SPLIT_BATCH_BYTES = 4 * 1024 * 1024; // 一批攒到约这么多字节就交给缓冲区（宽行时防止内存暴涨）
const SPLIT_CHUNK_BYTES = 64 * 1024 * 1024; // 单段超过这么大时缩小段宽
const SPLIT_STALL_MS = 5 * 60 * 1000; // 一段查询这么久没收到任何数据，当作连接已断
const SPLIT_MEM_BYTES = 8 * 1024 * 1024; // 单段在内存里最多放这么多（序列化后），超过就写临时文件
const DEFAULT_EXPORT_COMPRESS = true; // 只在服务器支持时生效，不改变导出内容
const AUTO_PARALLEL_MIN_ROWS = 10000; // 没指定 parallel 时，预计行数达到这么多才自动并行
const PRI_KEY_FLAG = 2;

function writeFull(fd, buf) {
  let off = 0;
  while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
}

function readFull(fd, buf, position) {
  let off = 0;
  while (off < buf.length) {
    const n = fs.readSync(fd, buf, off, buf.length - off, position + off);
    if (n === 0) break;
    off += n;
  }
  return off;
}

class SpillBuffer {
  constructor(file) {
    this.file = file;
    this.mem = [];
    this.memBytes = 0;
    this.fd = null;
    this.size = 0;
    this.rows = 0;
    this.disposed = false;
  }

  add(rows) {
    if (this.disposed || !rows.length) return;
    const buf = v8.serialize(rows);
    this.rows += rows.length;
    if (this.fd === null && this.memBytes + buf.length > SPLIT_MEM_BYTES) {
      this.fd = fs.openSync(this.file, 'wx+', 0o600);
      activeTempPaths.add(this.file);
      for (const b of this.mem) this.writeFrame(b);
      this.mem = [];
      this.memBytes = 0;
    }
    if (this.fd !== null) this.writeFrame(buf);
    else {
      this.mem.push(buf);
      this.memBytes += buf.length;
    }
  }

  get bytes() { return this.memBytes + this.size; }

  writeFrame(buf) {
    const head = Buffer.alloc(4);
    head.writeUInt32BE(buf.length, 0);
    writeFull(this.fd, head);
    writeFull(this.fd, buf);
    this.size += 4 + buf.length;
  }

  * read() {
    if (this.fd === null) {
      for (const b of this.mem) {
        if (this.disposed) return;
        yield v8.deserialize(b);
      }
      return;
    }
    const head = Buffer.alloc(4);
    let pos = 0;
    while (!this.disposed && pos < this.size) {
      if (readFull(this.fd, head, pos) < 4) return;
      const len = head.readUInt32BE(0);
      pos += 4;
      const data = Buffer.allocUnsafe(len);
      if (readFull(this.fd, data, pos) < len) return;
      pos += len;
      yield v8.deserialize(data);
    }
  }

  dispose() {
    if (this.disposed) return;
    this.disposed = true;
    this.mem = [];
    if (this.fd !== null) {
      try { fs.closeSync(this.fd); } catch { /* ignore */ }
      try { fs.unlinkSync(this.file); } catch { /* ignore */ }
      activeTempPaths.delete(this.file);
    }
  }
}

// v8 反序列化后二进制值可能变成普通 Uint8Array，转回 Buffer，和单连接导出保持一致。
function fixBuffers(row) {
  for (let i = 0; i < row.length; i++) {
    const v = row[i];
    if (v && typeof v === 'object' && v instanceof Uint8Array && !Buffer.isBuffer(v)) {
      row[i] = Buffer.from(v.buffer, v.byteOffset, v.byteLength);
    }
  }
}

function queryFields(c, sql, values) {
  return new Promise((resolve, reject) => {
    const settle = trackPending(c, reject);
    c.query({ sql, values, timeout: READ_TIMEOUT_MS, rowsAsArray: true }, (err, _rows, fields) => settle(() => (err ? reject(err) : resolve(Array.isArray(fields) ? fields : []))));
  });
}

// SQL 末尾的 ORDER BY 是否正好按这一结果列升序（写了表名前缀时，表别名也要对上）。
function ordersBySplitColumn(sql, f) {
  const m = /\border\s+by\s+(?:`?([\w$]+)`?\.)?`?([\w$]+)`?(?:\s+asc)?\s*;?\s*$/i.exec(stripCommentsKeepQuoted(sql).trim());
  if (!m || m[2].toLowerCase() !== String(f.name).toLowerCase()) return false;
  return !m[1] || m[1].toLowerCase() === String(f.table || '').toLowerCase();
}

// EXPLAIN 必须是传统表格格式（MySQL 8.0.32 起可以把默认格式改成 JSON/TREE），否则读不懂执行计划。
function isTraditionalPlan(plan) {
  return Array.isArray(plan) && plan.length > 0 && plan.every((r) => r && 'select_type' in r && 'type' in r && 'rows' in r);
}

// 没指定 split_by 时自动找分段列：结果里的整数主键列（优先叫 id 的）。
// checkSize 为 true 时还按 EXPLAIN 的行数估计判断值不值得并行。
// 返回 { column, est } 或 { reason }（不并行的原因；small 表示只是行数少）。
async function autoSplit(c, sql, bound, checkSize) {
  const inner = stripCommentsKeepQuoted(sql).trim().replace(/;\s*$/, '').trim();
  if (!/^select\b/i.test(inner)) return { reason: '只有以 SELECT 开头的查询能分段', small: true };
  if (/\b(group\s+by|distinct|union|limit|over)\b/i.test(stripComments(sql))) {
    return { reason: '查询带 GROUP BY、DISTINCT、UNION、LIMIT 或窗口函数，不能分段', small: true };
  }
  let est = null;
  if (checkSize) {
    // 先看行数估计：行数少就不值得多开连接，也不再多查字段信息。
    const plan = await runSimple(c, `EXPLAIN ${inner}`, bound);
    if (!isTraditionalPlan(plan)) return { reason: '读不懂这个数据库的执行计划格式' };
    const first = plan[0] || {};
    const filtered = first.filtered === undefined || first.filtered === null ? 100 : Number(first.filtered);
    est = Math.round((Number(first.rows) || 0) * filtered / 100);
    if (est < AUTO_PARALLEL_MIN_ROWS) return { reason: `预计约 ${est} 行`, small: true };
  }
  const fields = await queryFields(c, `(${inner}) LIMIT 0`, bound);
  const lowerNames = fields.map((x) => String(x.name).toLowerCase());
  if (new Set(lowerNames).size !== lowerNames.length) {
    return { reason: '结果里有重名列（给重名的列起别名，例如 rs.id AS rs_id，就能自动并行）' };
  }
  const cands = fields.filter((f) => (f.flags & PRI_KEY_FLAG) && INT_TYPES.has(f.columnType) && f.columnType !== T.YEAR);
  if (!cands.length) return { reason: '查询结果里没有整数主键列（把主键 id 加进 SELECT 就能自动并行）' };
  const pick = cands.find((f) => String(f.name).toLowerCase() === 'id') || cands[0];
  if (/\border\s+by\b/i.test(stripComments(sql))) {
    // 只按分段列升序排序时并行结果本来就有序；按其它列排序就不并行，保证顺序。
    if (!ordersBySplitColumn(sql, pick)) {
      return { reason: `SQL 按其它列排序（只有不排序或 ORDER BY ${pick.name} 时才能并行，排序可以导出后在 pandas 里做）` };
    }
  }
  return { column: pick.name, est };
}

// 检查能不能按 split_by 分段。返回 { fields, wrapped, col, lo, hi, field }，
// 不适合分段时返回 { fallback: 原因 }（改用单连接导出）；split_by 本身填错时抛 SPLIT_INVALID。
async function planSplit(c, sql, bound, splitBy, timeoutMs) {
  const inner = stripCommentsKeepQuoted(sql).trim().replace(/;\s*$/, '').trim();
  if (!/^select\b/i.test(inner)) {
    return { fallback: '只有以 SELECT 开头的查询能分段（WITH、SHOW 等不支持）' };
  }
  // 字段信息用原语句取，保证加密字段识别和字段类型与单连接导出完全一致。
  const fields = await queryFields(c, `(${inner}) LIMIT 0`, bound);
  let idx = fields.findIndex((f) => f.name === splitBy);
  if (idx < 0) {
    const lower = splitBy.toLowerCase();
    const hits = [];
    fields.forEach((f, i) => { if (String(f.name).toLowerCase() === lower) hits.push(i); });
    if (hits.length === 1) idx = hits[0];
  }
  if (idx < 0) {
    throw new UserError(`split_by 指定的列「${splitBy}」不在查询结果里（要分段需把它加进 SELECT，通常用主键 id）`, 'SPLIT_INVALID');
  }
  const f = fields[idx];
  if (!INT_TYPES.has(f.columnType) || f.columnType === T.YEAR) {
    throw new UserError(`split_by 列「${f.name}」不是整数类型（分段只能用整数列，最好是自增主键 id）`, 'SPLIT_INVALID');
  }
  const names = fields.map((x) => String(x.name).toLowerCase());
  if (new Set(names).size !== names.length) {
    return { fallback: '结果里有重名列' };
  }
  const col = '_cindy_t.`' + String(f.name).replace(/`/g, '``') + '`';
  const wrapped = `SELECT * FROM (${inner}) AS _cindy_t`;
  const plan = await runSimple(c, `EXPLAIN ${wrapped} WHERE ${col} >= 0 AND ${col} < 1`, bound);
  if (!isTraditionalPlan(plan)) {
    return { fallback: '读不懂这个数据库的执行计划格式，没法确认能安全分段' };
  }
  if (plan.some((r) => /DERIVED|UNION|MATERIALIZED/i.test(String(r.select_type || '')))) {
    return { fallback: '这条查询带 GROUP BY、DISTINCT、LIMIT、UNION、窗口函数或子查询表，没法按列拆开' };
  }
  const first = plan[0] || {};
  if (/^(ALL|index)$/i.test(String(first.type || ''))) {
    return { fallback: `按「${f.name}」分段时每一段都要扫全表（这一列可能没有索引）` };
  }
  const [mm] = await runSimple(c, `SELECT MIN(${col}) AS lo, MAX(${col}) AS hi FROM (${inner}) AS _cindy_t`, bound, timeoutMs);
  if (!mm || mm.lo === null || mm.lo === undefined) {
    return { fallback: '查询结果为空，或分段列全是空值' };
  }
  return {
    fields,
    wrapped,
    col,
    lo: BigInt(String(mm.lo)),
    hi: BigInt(String(mm.hi)),
    field: f,
  };
}

// CSV 输出：gzip 时写进 gzip 流再落盘；对外接口和 fs.WriteStream 一致（write / once / on / end / destroy）。
function createCsvOut(claimed, gzip) {
  const file = fs.createWriteStream(claimed.tmp, { fd: claimed.fd, encoding: 'utf8' });
  if (!gzip) return file;
  const gz = zlib.createGzip({ level: 6 });
  gz.on('error', (err) => file.destroy(err));
  gz.pipe(file);
  return {
    write: (s) => gz.write(s),
    once: (ev, fn) => gz.once(ev, fn),
    removeListener: (ev, fn) => gz.removeListener(ev, fn),
    on: (ev, fn) => { gz.on(ev, fn); file.on(ev, fn); },
    end: (cb) => {
      let called = false;
      const done = (err) => { if (!called) { called = true; cb(err); } };
      file.once('finish', () => done());
      file.once('error', done);
      gz.end();
    },
    destroy: () => { gz.destroy(); file.destroy(); },
  };
}

function startBackgroundExport(job, ctx) {
  const {
    c, conn, sql, bound, crypt, mode, format, parquet, excelSafe, dir, base, claimed, timeoutMs,
  } = ctx;
  const extraConns = ctx.extraConns || [];
  const gzip = !!ctx.gzip;
  activeTempPaths.add(claimed.tmp);

  let fields = [];
  let encSet = new Set();
  let dateSet = new Set();
  let failures = 0;
  let capped = false;
  let kinds = [];
  let sink = null; // Parquet
  let fdOpen = true;
  const closeFd = () => { if (fdOpen) { fdOpen = false; fs.closeSync(claimed.fd); } };
  const out = parquet ? null : createCsvOut(claimed, gzip);
  let abortQuery = null;
  const notesExtra = Array.isArray(ctx.notes) ? ctx.notes.slice() : [];
  let parallelInfo = null;
  const closeExtras = () => { for (const x of extraConns) closeHard(x); };
  const closeAll = () => { closeHard(c); closeExtras(); };

  job.abort = () => {
    if (job.settled) return;
    job.cancelRequested = true;
    if (abortQuery) abortQuery();
  };

  // 无论有没有新行，都定时向当前正在等待的调用发送进度心跳，避免慢查询出首行前被判静默。
  const ticker = setInterval(() => {
    for (const cid of job.progressCallIds) sendProgress(cid, job.rows);
  }, PROGRESS_EVERY_MS);

  // 拿到字段信息：识别加密列和日期列，建 Parquet 写入器或写 CSV 表头。出错时抛出。
  const onFields = (f) => {
    fields = Array.isArray(f) ? f : [];
    encSet = new Set(fields.map((x, i) => (ruleMatches(conn.encrypted, conn, x.schema, x.orgTable, x.orgName) ? i : -1)).filter((i) => i >= 0));
    if (encSet.size && !crypt.cipher && mode !== 'cipher') {
      throw new UserError('结果里有加密字段，但还没有保存字段解密密钥。请先在插件设置里保存，或用 encrypted_fields:"cipher" 保持密文导出。', 'NOT_CONFIGURED');
    }
    dateSet = new Set(fields.map((x, i) => (DATETIME_TYPES.has(x.columnType) ? i : -1)).filter((i) => i >= 0));
    const names = dedupeNames(fields.map((x) => x.name));
    if (parquet) {
      kinds = fields.map((x, i) => parquetKind(x, encSet.has(i)));
      sink = createParquetSink(claimed.fd, names, kinds);
      return;
    }
    out.write(names.map((n) => csvField(n, excelSafe)).join(',') + '\n');
  };

  // 处理并写入一行。返回 'cap'（到达行数上限，未写入）、'yield'（刚写完一个 Parquet 行组，应让出事件循环）、
  // 'drain'（CSV 缓冲已满，应等 drain）或 null。Parquet 编码出错时抛出。
  const onRow = (row) => {
    if (job.rows >= EXPORT_MAX_ROWS) return 'cap';
    for (const i of encSet) {
      if (mode === 'cipher' || row[i] === null || row[i] === undefined) continue;
      const d = crypt.cipher.decrypt(row[i]);
      if (!d.ok) { row[i] = '[解密失败]'; failures++; continue; }
      row[i] = mode === 'masked' && d.value ? maskSample(d.value) : d.value;
    }
    for (const i of dateSet) {
      if (typeof row[i] === 'string' && row[i].startsWith('0000-00-00')) row[i] = null; // 零日期写成空值
    }
    job.rows++;
    if (parquet) return sink.push(row) ? 'yield' : null;
    return out.write(row.map((v) => csvField(v, excelSafe)).join(',') + '\n') ? null : 'drain';
  };

  // 多连接分段拉取，按区间顺序交给 onRow 写入。isStopped() 为 true 时尽快退出。
  const runParallel = async (split, isStopped) => {
    const conns = [c, ...extraConns];
    const { wrapped, col, lo, hi } = split;
    const windowSize = conns.length * 2 + 2; // 最多领先写入进度这么多段，控制内存和临时文件
    const chunks = new Map();
    let cursor = lo;
    // 起始区间宽度：让每个连接至少分到几段，小表也能并行；之后按每段实际行数自动调整。
    const perConn = (hi - lo + 1n) / BigInt(conns.length * 4);
    let width = perConn < 1n ? 1n : (perConn < SPLIT_START_WIDTH ? perConn : SPLIT_START_WIDTH);
    let nextSeq = 0;
    let writeSeq = 0;
    // 分段列可能为 NULL：总是单独查一段 IS NULL（字段信息不一定可靠），
    // 并放在最前面，和 MySQL 升序排序时 NULL 排在最前一致。
    let nullPending = true;
    let workersLeft = conns.length;
    let firstError = null;
    let halted = false;
    let writerWake = null;
    let advanceWaiters = [];
    const wakeWriter = () => { const f = writerWake; writerWake = null; if (f) f(); };
    const wakeWorkers = () => { const list = advanceWaiters; advanceWaiters = []; for (const f of list) f(); };
    const stopped = () => halted || firstError !== null || isStopped();

    const take = () => {
      if (nextSeq - writeSeq >= windowSize) return 'wait';
      if (nullPending) {
        nullPending = false;
        return { seq: nextSeq++, where: `${col} IS NULL` };
      }
      if (cursor <= hi) {
        // 段宽不超过剩余区间的 1/(连接数×2)：主键有大段空洞时，不会一段吞掉剩下的全部数据。
        const cap = (hi - cursor + 1n) / BigInt(conns.length * 2);
        const w = cap >= 1n && width > cap ? cap : width;
        const a = cursor;
        const b = cursor + w;
        cursor = b;
        // 段内也按分段列排序：不依赖执行计划，整个文件按分段列升序。
        return { seq: nextSeq++, where: `${col} >= ${a} AND ${col} < ${b} ORDER BY ${col}` };
      }
      return null;
    };

    // 拉取一段写进 buf。discard() 为 true 时只收不存（这一段已经由别的连接拉完）。
    const fetchChunk = (cx, where, buf, discard) => new Promise((resolve, reject) => {
      let batch = [];
      let batchBytes = 0;
      let failed = false;
      let watchdog = null;
      const settle = () => { failed = true; clearInterval(watchdog); cx.cindyAbort = null; };
      cx.cindyAbort = (err) => { if (!failed) { settle(); reject(err); } };
      if (cx._fatalError || cx._closing || (cx.stream && cx.stream.destroyed)) {
        const err = new Error('连接已断开');
        err.code = 'CINDY_CONN_CLOSED';
        err.fatal = true;
        cx.cindyAbort(err);
        return;
      }
      // 看门狗：很久没收到任何数据（链路被静默丢弃时系统也不报错），当作连接已断。
      let lastBytes = cx.stream ? cx.stream.bytesRead : 0;
      let lastActive = Date.now();
      watchdog = setInterval(() => {
        const now = cx.stream ? cx.stream.bytesRead : 0;
        if (now !== lastBytes) { lastBytes = now; lastActive = Date.now(); return; }
        if (Date.now() - lastActive < SPLIT_STALL_MS) return;
        const err = new Error(`连接 ${Math.round(SPLIT_STALL_MS / 60000)} 分钟没有收到数据，已断开`);
        err.code = 'CINDY_STALLED';
        closeHard(cx, err);
      }, 10000);
      const q = cx.query({ sql: `${wrapped} WHERE ${where}`, values: bound, timeout: timeoutMs, rowsAsArray: true });
      q.on('result', (row) => {
        if (failed || !Array.isArray(row)) return;
        if (discard && discard()) { batch = []; batchBytes = 0; return; }
        batch.push(row);
        for (const v of row) batchBytes += v === null || v === undefined ? 1 : (typeof v === 'string' || Buffer.isBuffer(v) ? v.length : 8);
        if (batch.length >= SPLIT_BATCH_ROWS || batchBytes >= SPLIT_BATCH_BYTES) {
          try { buf.add(batch); } catch (err) { settle(); closeHard(cx); reject(err); return; }
          batch = [];
          batchBytes = 0;
        }
      });
      q.on('error', (err) => { if (!failed) { settle(); reject(err); } });
      q.on('end', () => {
        if (failed) return;
        settle();
        try { if (!(discard && discard())) buf.add(batch); resolve(); } catch (err) { reject(err); }
      });
    });

    let avgChunkMs = 0; // 已完成分段的平均耗时（指数平均）
    let retired = 0;
    let duplicates = 0;
    const finishChunk = (chunk, ms) => {
      chunk.done = true;
      avgChunkMs = avgChunkMs ? avgChunkMs * 0.8 + ms * 0.2 : ms;
      const n = chunk.buf.rows;
      const bytes = chunk.buf.bytes;
      if ((n > SPLIT_MAX_ROWS || bytes > SPLIT_CHUNK_BYTES) && width > 1n) width /= 2n;
      else if (n < SPLIT_MIN_ROWS && bytes < SPLIT_CHUNK_BYTES / 4 && width < SPLIT_MAX_WIDTH) width *= 2n;
      wakeWriter();
    };

    // 网络上不同连接的速度可能差很多：空闲连接发现某段拖得明显比平时久，就把同一段再拉一遍，
    // 谁先拉完用谁。重拉的连接也慢时，可以再换一个连接接手（每段同时最多 3 个连接在拉）。
    // 拉这一段的连接都出错淘汰了（runners 为空），不管等了多久都立刻重拉。
    const MAX_RUNNERS = 3;
    const straggler = (cx) => {
      const multi = conns.filter((x) => !x.retired && !x.exited).length > 1;
      const limit = Math.max(SPLIT_STRAGGLER_MS, avgChunkMs * 3);
      const now = Date.now();
      let best = null;
      for (const ch of chunks.values()) {
        if (ch.done || ch.runners.has(cx)) continue;
        if (ch.runners.size > 0) {
          if (!multi || ch.runners.size >= MAX_RUNNERS) continue;
          let latest = 0;
          for (const st of ch.runners.values()) if (st > latest) latest = st;
          if (now - latest < limit) continue;
        }
        if (!best || ch.seq < best.seq) best = ch;
      }
      return best;
    };

    const retire = (x) => {
      if (x.retired) return;
      x.retired = true;
      retired++;
      closeHard(x);
    };
    // 停掉另一个连接上多余的拉取。能确认连接号时只停那条查询，否则断开该连接。
    const stopRunner = (killer, r, chunk) => {
      if (r.retired || r.exited || r === killer) return;
      if (r.cindyServerId) {
        r.killedAt = Date.now();
        killer.query({ sql: `KILL QUERY ${r.cindyServerId}` }, () => { /* 已结束或失败都无妨 */ });
        // 服务器可能早已发完、数据还在路上，停查询不起作用：几秒后还没结束就断开这个连接。
        setTimeout(() => { if (!halted && chunk.runners.has(r)) retire(r); }, 5000);
      } else {
        retire(r);
      }
    };
    const ER_QUERY_INTERRUPTED = 1317;
    const wasKilled = (cx, err) => err && err.errno === ER_QUERY_INTERRUPTED && cx.killedAt && Date.now() - cx.killedAt < 120000;

    // cx 先拉完这一段：比它更早开始、还没拉完的连接明显更慢，断开（不能只停查询：服务器可能早已
    // 发完，剩下的数据还在路上）；比它晚开始的重拉只停掉那条查询。
    const win = (chunk, cx, buf) => {
      const myStart = chunk.runners.get(cx);
      chunk.runners.delete(cx);
      chunk.buf = buf;
      finishChunk(chunk, Date.now() - myStart);
      for (const [r, st] of chunk.runners) {
        if (st <= myStart) retire(r);
        else stopRunner(cx, r, chunk);
      }
    };

    // 用 cx 拉一段（第一次拉或重拉）。连接本身出错时抛出。
    let bufSeq = 0;
    const runChunk = async (cx, chunk) => {
      chunk.runners.set(cx, Date.now());
      let buf = null;
      try {
        for (let attempt = 0; ; attempt++) {
          buf = new SpillBuffer(`${claimed.full}.${chunk.seq}-${bufSeq++}.chunk.part`);
          try {
            await fetchChunk(cx, chunk.where, buf, () => chunk.done);
          } catch (err) {
            buf.dispose();
            buf = null;
            if (halted) return; // 数据已全部写完，正在断开多余的下载
            if (cx.retired) throw err;
            if (chunk.done) {
              // 这一段已由别的连接拉完，本连接的查询被停掉：接着干别的。
              if (wasKilled(cx, err)) return;
              // 这一段已经拉完，本连接却出了别的错：还有别的连接时只淘汰这个连接，不影响导出。
              if (conns.some((x) => x !== cx && !x.retired && !x.exited)) { retire(cx); return; }
              throw err;
            }
            // 停止指令晚到、误停了这一段：重拉（最多 3 次）。
            if (attempt < 3 && wasKilled(cx, err)) continue;
            throw err;
          }
          if (chunk.done) return; // 别的连接先拉完了（finally 里释放 buf）
          win(chunk, cx, buf);
          buf = null;
          return;
        }
      } finally {
        if (buf) buf.dispose();
        chunk.runners.delete(cx);
      }
    };

    const idleWait = () => new Promise((r) => {
      const done = () => { clearTimeout(timer); r(); };
      const timer = setTimeout(done, 500);
      advanceWaiters.push(done);
    });

    const worker = async (cx) => {
      try {
        for (;;) {
          if (stopped() || cx.retired) return;
          const t = take();
          if (t === 'wait' || t === null) {
            const victim = straggler(cx);
            if (victim) {
              duplicates++;
              await runChunk(cx, victim);
              continue;
            }
            if (t === null && Array.from(chunks.values()).every((ch) => ch.done)) return;
            await idleWait();
            continue;
          }
          const chunk = { seq: t.seq, where: t.where, buf: null, done: false, runners: new Map() };
          chunks.set(t.seq, chunk);
          await runChunk(cx, chunk);
        }
      } catch (err) {
        if (cx.retired || halted) return; // 被淘汰的慢连接
        // 断线、超时这类连接错误：还有别的连接在干活，就只淘汰这个连接，
        // 它没拉完的段（已没有连接在拉）由别的连接立刻重拉。
        if (firstError === null && !stopped() && isConnError(err)
          && conns.some((x) => x !== cx && !x.retired && !x.exited)) {
          retire(cx);
          wakeWorkers();
          return;
        }
        if (firstError === null) firstError = err;
        for (const x of conns) closeHard(x);
        wakeWorkers();
      } finally {
        cx.exited = true;
        workersLeft--;
        wakeWriter();
        wakeWorkers();
      }
    };

    const workerDone = Promise.all(conns.map((x) => worker(x)));
    let sinceYield = 0;
    let hitCap = false;
    try {
      outer:
      for (;;) {
        if (firstError) throw firstError;
        if (isStopped()) return { capped: false };
        const chunk = chunks.get(writeSeq);
        if (!chunk || !chunk.done) {
          if (!chunk && workersLeft === 0) {
            if (cursor <= hi || nullPending) throw new Error('分段导出意外中断：还有数据没拉取');
            break;
          }
          // 所有段都已写完：剩下的连接只是在收多余的重拉数据，不用等。
          if (!chunk && cursor > hi && !nullPending && chunks.size === 0) break;
          if (workersLeft === 0) throw new Error('分段导出意外中断：所有连接都已断开');
          await new Promise((r) => { writerWake = r; });
          continue;
        }
        for (const rows of chunk.buf.read()) {
          for (const row of rows) {
            if (isStopped() || firstError) continue outer;
            if (!Array.isArray(row) || row.length !== fields.length) continue;
            fixBuffers(row);
            const r = onRow(row);
            if (r === 'cap') { hitCap = true; break outer; }
            if (r === 'drain') {
              await new Promise((res) => {
                const done = () => { clearTimeout(timer); out.removeListener('drain', done); res(); };
                const timer = setTimeout(done, 1000);
                out.once('drain', done);
              });
              sinceYield = 0;
            } else if (r === 'yield' || ++sinceYield >= 5000) {
              sinceYield = 0;
              await new Promise((res) => setImmediate(res));
            }
          }
        }
        chunk.buf.dispose();
        chunks.delete(writeSeq);
        writeSeq++;
        wakeWorkers();
      }
      if (hitCap) {
        halted = true;
        for (const x of conns) closeHard(x);
        wakeWorkers();
      } else if (workersLeft > 0) {
        // 数据已全部写完，断开还在收多余数据的连接（服务器上的查询已经发完，只是还在路上）。
        halted = true;
        for (const x of conns) if (x.cindyAbort) closeHard(x);
        wakeWorkers();
      }
      await workerDone;
      if (firstError && !hitCap) throw firstError;
      parallelInfo = {
        splitBy: ctx.splitBy, auto: ctx.autoChosen || undefined, connections: conns.length, chunks: writeSeq,
        slowConnectionsDropped: retired || undefined, rerunChunks: duplicates || undefined,
      };
      return { capped: hitCap };
    } finally {
      for (const ch of chunks.values()) if (ch.buf) ch.buf.dispose();
      chunks.clear();
    }
  };

  (async () => {
    let hardTimer = null;
    const prepStarted = Date.now();
    try {
      // 准备阶段取消：能确认连接号时先用空闲的额外连接停掉服务器上正在跑的查询（如 MIN/MAX），
      // 再断开所有连接；断开会让等待中的查询立即报错。
      abortQuery = () => {
        const killer = extraConns.find((x) => !x.retired);
        if (!killer || !c.cindyServerId) { closeAll(); return; }
        let done = false;
        const finish = () => { if (!done) { done = true; closeAll(); } };
        try { killer.query({ sql: `KILL QUERY ${c.cindyServerId}` }, finish); } catch { finish(); }
        setTimeout(finish, 2000);
      };
      const all = [c, ...extraConns];
      for (const x of all) {
        try { await runSimple(x, `SET SESSION max_execution_time = ${timeoutMs}`); } catch { /* 忽略 */ }
        try { await runSimple(x, 'SET SESSION net_write_timeout = 600'); } catch { /* 忽略 */ }
        if (extraConns.length) {
          // 只有服务器报的连接号和握手时拿到的一致，才允许用 KILL QUERY 停掉多余的重拉，
          // 避免中间代理改写连接号时误停别人的查询。
          try {
            const [r] = await runSimple(x, 'SELECT CONNECTION_ID() AS id, @@server_uuid AS su');
            if (r && Number(r.id) === x.threadId && r.su) { x.cindyServerId = Number(r.id); x.cindyServerUuid = String(r.su); }
          } catch { /* 忽略（如 MariaDB 没有 server_uuid）：只用断开连接的方式停止 */ }
          // 一致性快照只在 REPEATABLE READ 下生效（有的云数据库默认 READ COMMITTED）。
          try { await runSimple(x, 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ'); } catch { /* 忽略 */ }
        }
      }
      // 地址背后可能是负载均衡、连到不同实例：所有连接都在同一台服务器上才允许用 KILL QUERY。
      if (extraConns.length) {
        const uuids = new Set(all.map((x) => x.cindyServerUuid || ''));
        if (uuids.size !== 1 || uuids.has('')) for (const x of all) x.cindyServerId = undefined;
      }
      let splitBy = ctx.splitBy;
      if (extraConns.length) {
        // 多个连接同时开一致性快照，各段读到的是同一时刻附近的数据。
        const started = await Promise.allSettled(all.map((x) => runSimple(x, 'START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY')));
        const bad = started.find((r) => r.status === 'rejected');
        if (bad) {
          if (job.cancelRequested) throw bad.reason;
          // 部分兼容 MySQL 的数据库不支持这个写法：改用单连接导出，不让导出失败。
          notesExtra.push(`没有分段并行：数据库不支持一致性快照（${String((bad.reason && (bad.reason.sqlMessage || bad.reason.message)) || bad.reason).slice(0, 120)}），已改用单个连接导出。`);
          splitBy = '';
          closeExtras();
          extraConns.length = 0;
          try { await runSimple(c, 'ROLLBACK'); } catch { /* 忽略 */ }
          await runSimple(c, 'START TRANSACTION READ ONLY');
        }
      } else {
        await runSimple(c, 'START TRANSACTION READ ONLY');
      }
      let split = null;
      if (splitBy) {
        try {
          split = await planSplit(c, sql, bound, splitBy, timeoutMs);
        } catch (err) {
          if (job.cancelRequested) throw err;
          // split_by 填错或分段准备出错都不让导出失败，改用单连接导出并在 note 里说明原因。
          split = {
            fallback: err instanceof UserError
              ? err.message
              : `分段准备失败（${String((err && (err.sqlMessage || err.message)) || err).slice(0, 200)}）`,
          };
        }
        if (split.fallback) {
          notesExtra.push(`没有分段并行：${split.fallback}，已改用单个连接导出。`);
          split = null;
          closeExtras();
        } else if (/\border\s+by\b/i.test(stripComments(sql)) && !ordersBySplitColumn(sql, split.field)) {
          // 只按分段列升序排序时文件本来就是这个顺序，不用提示。
          notesExtra.push(`分段导出时整个文件按「${split.field.name}」升序排列，SQL 里的 ORDER BY 没有生效。`);
        }
      }
      abortQuery = null;
      if (job.cancelRequested) throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');
      if (excelSafe) out.write('\ufeff');

      await new Promise((resolve, reject) => {
        let finished = false;
        const fail = (err) => {
          if (finished) return;
          finished = true;
          clearTimeout(hardTimer);
          closeAll();
          reject(err);
        };
        const end = parquet
          ? () => {
            clearTimeout(hardTimer);
            try {
              if (!sink) throw new UserError('这条语句没有返回结果集，无法导出。');
              sink.finish();
              closeFd();
              resolve();
            } catch (err) { reject(err); }
          }
          : () => {
            clearTimeout(hardTimer);
            out.end((err) => (err ? reject(err) : resolve()));
          };
        if (out) out.on('error', fail);
        abortQuery = () => fail(new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED'));
        if (job.cancelRequested) { abortQuery(); return; }

        hardTimer = setTimeout(() => {
          fail(new UserError(
            `导出已超过 ${job.timeoutMinutes} 分钟上限，已停止。可以按时间或主键 ID 分段导出，或在 mysql_export 中调大 timeout_minutes（最高 ${MAX_EXPORT_TIMEOUT_MINUTES} 分钟）。`,
            'EXPORT_TIMEOUT',
          ));
        }, Math.max(1000, timeoutMs - (Date.now() - prepStarted)));

        if (split) {
          try { onFields(split.fields); } catch (err) { fail(err); return; }
          runParallel(split, () => finished).then((r) => {
            if (finished) return;
            if (r && r.capped) capped = true;
            finished = true;
            end();
          }, fail);
          return;
        }

        c.cindyAbort = fail; // 断线时流式查询收不到错误，由连接的 error 事件转告
        const q = c.query({ sql, values: bound, timeout: timeoutMs, rowsAsArray: true });
        q.on('fields', (f) => {
          if (finished || fields.length) return; // 只导出第一个结果集
          try { onFields(f); } catch (err) { fail(err); }
        });
        q.on('result', (row) => {
          if (finished || !Array.isArray(row) || row.length !== fields.length) return;
          let r;
          try { r = onRow(row); } catch (err) { fail(err); return; }
          if (r === 'cap') {
            capped = true;
            finished = true;
            closeHard(c);
            end();
            return;
          }
          if (r === 'yield') {
            // 每完成一个行组的同步编码后让出事件循环，保证进度心跳、状态查询与取消指令及时响应。
            c.pause();
            setImmediate(() => { if (!finished) c.resume(); });
          } else if (r === 'drain') {
            c.pause();
            out.once('drain', () => { if (!finished) c.resume(); });
          }
        });
        q.on('error', fail);
        q.on('end', () => { if (!finished) { finished = true; end(); } });
      });

      if (job.cancelRequested) throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');

      const target = finalizeTemp(dir, base, claimed);
      const headerNames = dedupeNames(fields.map((f) => f.name));
      const columns = fields.map((f, i) => ({
        name: headerNames[i],
        type: parquet ? parquetPandasType(kinds[i], f, encSet.has(i)) : pandasType(f, encSet.has(i)),
        encrypted: encSet.has(i) || undefined,
      }));
      const rel = path.posix.join('exports', target.name);
      let snippet;
      if (parquet) {
        snippet = `pd.read_parquet(${JSON.stringify(rel)}, dtype_backend="numpy_nullable")`;
      } else {
        const dtype = {};
        const dates = [];
        for (const col of columns) {
          if (col.type === 'datetime') dates.push(col.name);
          else dtype[col.name] = col.type;
        }
        snippet = `pd.read_csv(${JSON.stringify(rel)}, dtype=${JSON.stringify(dtype)}, parse_dates=${JSON.stringify(dates)}, keep_default_na=False, na_values=[""])`;
      }
      const notes = [];
      if (capped) notes.push(`超过 ${EXPORT_MAX_ROWS} 行，只导出了前 ${EXPORT_MAX_ROWS} 行，请按时间或 ID 分段导出。`);
      if (failures) notes.push(`有 ${failures} 个加密值没能解密，已写成 [解密失败]。`);
      if (headerNames.some((n, i) => n !== fields[i].name)) notes.push('结果里有重名列，已在文件中改名为 列名_2、列名_3。');
      if (parquet) {
        notes.push('Parquet 文件已带好字段类型：NULL 读入后是缺失值，空字符串保持为空字符串；日期时间不带时区；零日期写成了空值。读取需要本机装有 pyarrow（pip install pyarrow），dtype_backend 需要 pandas 2.0 以上，旧版 pandas 去掉这个参数即可。');
        if (sink && sink.badDates) notes.push(`有 ${sink.badDates} 个日期值无法识别（如月份或日期为 0），写成了空值。`);
        if (columns.some((col, i) => DECIMAL_TYPES.has(fields[i].columnType) && !col.encrypted)) notes.push('DECIMAL 列按文本保存以保证精确，计算前用 pd.to_numeric 或 decimal.Decimal 转换。');
      } else {
        notes.push('NULL 和空字符串在文件里都是空值，读入后都是 NaN；零日期 0000-00-00 写成了空值。');
        if (gzip) notes.push('文件是 gzip 压缩的 CSV，pandas 按扩展名自动解压，命令行可用 gunzip 解开。');
      }
      if (excelSafe) notes.push('Excel 模式下以 = + - @ 开头的值前面加了单引号，防止被当成公式。');
      if (encSet.size && mode === 'plain') notes.push('文件里加密字段是明文，用完请删除，不要外传。');
      notes.push(...notesExtra);

      job.finishedAt = Date.now();
      const elapsedSeconds = Math.max(0, Math.round((job.finishedAt - job.startedAt) / 1000));
      job.status = 'completed';
      job.result = {
        kind: 'export',
        job_id: job.id,
        format,
        gzip: gzip || undefined,
        file: rel,
        absolutePath: target.full,
        rows: job.rows,
        bytes: fs.statSync(target.full).size,
        elapsedSeconds,
        compress: ctx.compress || undefined,
        parallel: parallelInfo || undefined,
        columns,
        encryptedFields: encSet.size ? mode : undefined,
        pandas: `import pandas as pd\ndf = ${snippet}`,
        note: notes.join(' '),
      };
    } catch (err) {
      if (out) out.destroy();
      else { try { closeFd(); } catch { /* ignore */ } }
      try { fs.unlinkSync(claimed.tmp); } catch { /* ignore */ }
      job.finishedAt = Date.now();
      if (job.cancelRequested) {
        job.status = 'cancelled';
      } else {
        job.status = 'failed';
        job.error = friendlyError(err, conn, 'read');
      }
    } finally {
      clearTimeout(hardTimer);
      clearInterval(ticker);
      abortQuery = null;
      activeTempPaths.delete(claimed.tmp);
      closeAll();
      job.settled = true;
      wakeJobWaiters(job);
    }
  })();
}

async function exportCsv(request) {
  pruneExportJobs();
  const p = request.params || {};
  const sql = p.sql;
  assertSqlShape(sql);
  assertReadOnly(sql, 'mysql_export');
  const values = readValues(p);
  const encIdx = readEncryptParams(p, values);
  const waitSeconds = readWaitSeconds(p);
  const timeoutMinutes = readTimeoutMinutes(p);
  const timeoutMs = timeoutMinutes * 60 * 1000;
  const mode = ['plain', 'masked', 'cipher'].includes(p.encryptedMode) ? p.encryptedMode : 'plain';
  // 默认 Parquet；只要了 Excel BOM 没指定格式时按 CSV（BOM 只对 CSV 有意义）。
  const gzip = p.gzip === true;
  const format = p.format === undefined || p.format === null || p.format === '' ? (p.bom === true || gzip ? 'csv' : 'parquet') : p.format;
  if (format !== 'csv' && format !== 'parquet') throw new UserError('format 只能是 csv 或 parquet。');
  const parquet = format === 'parquet';
  const excelSafe = !parquet && p.bom === true;
  if (gzip && parquet) throw new UserError('gzip 只用于 CSV；Parquet 文件本身已经压缩过，不需要再 gzip。');
  if (gzip && excelSafe) throw new UserError('Excel 不能直接打开 .csv.gz 文件；要给 Excel 用请去掉 gzip，只给 pandas 用请去掉 excel_bom。');
  let compress = p.compress === undefined || p.compress === null ? DEFAULT_EXPORT_COMPRESS : p.compress === true;
  const splitBy = typeof p.splitBy === 'string' ? p.splitBy.trim().replace(/^`|`$/g, '') : '';
  let parallel = null; // null = 自动决定
  if (p.parallel !== undefined && p.parallel !== null && p.parallel !== '') {
    parallel = Number(p.parallel);
    if (!Number.isInteger(parallel) || parallel < 1 || parallel > MAX_EXPORT_PARALLEL) {
      throw new UserError(`parallel 必须是 1–${MAX_EXPORT_PARALLEL} 之间的整数。`);
    }
  } else if (splitBy) {
    parallel = DEFAULT_SPLIT_PARALLEL;
  }
  let splitColumn = splitBy;
  let autoChosen = false;
  const workdir = typeof p.workdir === 'string' ? p.workdir : '';
  if (!workdir || !path.isAbsolute(workdir) || !fs.existsSync(workdir)) {
    throw new UserError('拿不到当前任务的本地工作目录，无法导出文件。', 'NO_WORKDIR');
  }

  const running = runningExportJobs();
  if (running.length >= MAX_CONCURRENT_EXPORTS) {
    const ids = running.map((j) => j.id).join('、');
    throw new UserError(`当前已有 ${running.length} 个后台导出任务正在运行（${ids}），请先用 mysql_export_status 等待完成或取消后再启动新的导出。`, 'TOO_MANY_EXPORTS');
  }

  const conn = readConnParams(p);
  const password = readPassword(request);
  const exportId = typeof p.exportId === 'string' ? p.exportId : null;
  let cancelled = false;
  let c = null;
  let claimed = null;
  let handedOff = false;
  const extraConns = [];
  const notes = [];

  if (exportId) {
    pendingExportAborts.set(exportId, () => {
      cancelled = true;
      closeHard(c);
      for (const x of extraConns) closeHard(x);
    });
  }
  const checkCancelled = () => {
    if (cancelled) throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');
  };

  try {
    try {
      c = await openConnection(conn, password, { compress });
    } catch (err) {
      // 少数代理或旧版服务器不支持协议压缩：不带压缩再连一次，不影响导出本身。
      // 只在握手或协议层面出错时重试；连不上、密码错、连接数满等直接报错。
      const protocolError = err && /^(PROTOCOL_|ER_NET_|ER_HANDSHAKE_|Z_|ECONNRESET$|EPIPE$)/.test(String(err.code || ''));
      if (!compress || cancelled || !protocolError) throw err;
      compress = false;
      notes.push('这个连接不支持网络压缩，已改为不压缩传输。');
      c = await openConnection(conn, password);
    }
    if (compress && !(c.config && c.config.compress)) {
      compress = false; // 服务器没有协商压缩，按不压缩传输
      notes.push('数据库不支持网络压缩，已按不压缩传输。');
    }
    checkCancelled();
    await normalizeSqlMode(c);
    checkCancelled();
    const crypt = (await prepareCrypt(c, conn, request, encIdx.length > 0)) || { rules: conn.encrypted, cipher: null };
    const bound = encIdx.length ? applyEncryptParams(values, encIdx, crypt.cipher) : values;
    checkCancelled();
    if (!splitColumn && (parallel === null || parallel > 1)) {
      let auto;
      try {
        // 探测语句也放在只读事务里执行，和正式导出一样有只读保护。
        await runSimple(c, 'START TRANSACTION READ ONLY');
        try {
          auto = await autoSplit(c, sql, bound, parallel === null);
        } finally {
          try { await runSimple(c, 'ROLLBACK'); } catch { /* 忽略 */ }
        }
      } catch (err) {
        if (cancelled) throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');
        auto = { reason: '自动判断失败' };
      }
      checkCancelled();
      if (auto.column) {
        splitColumn = auto.column;
        autoChosen = parallel === null;
        if (parallel === null) parallel = DEFAULT_SPLIT_PARALLEL;
      } else {
        if (parallel !== null) notes.push(`没有分段并行：${auto.reason}，已改用单个连接导出。`);
        else if (!auto.small) notes.push(`未自动并行：${auto.reason}。`);
        parallel = 1;
      }
    }
    if (parallel === null) parallel = 1;
    if (parallel > 1) {
      // 额外连接在这里一次建好，后台导出不再需要数据库密码。
      const opened = await Promise.allSettled(Array.from({ length: parallel - 1 }, async () => {
        const x = await openConnection(conn, password, { compress });
        try {
          await normalizeSqlMode(x);
        } catch (err) {
          closeQuietly(x);
          throw err;
        }
        if (cancelled) {
          closeQuietly(x);
          throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');
        }
        extraConns.push(x);
        return x;
      }));
      checkCancelled();
      if (opened.some((r) => r.status === 'rejected')) {
        notes.push(`只建立了 ${extraConns.length + 1} 个连接（请求 ${parallel} 个，可能超过了数据库的连接数限制）。`);
      }
    }
    checkCancelled();

    const dir = ensureExportDir(workdir);
    const base = safeFileName(p.fileName);
    claimed = claimTemp(dir, base, gzip ? 'csv.gz' : format);

    const jobId = 'exp_' + nodeCrypto.randomBytes(6).toString('hex');
    const job = {
      id: jobId,
      callId: exportId,
      status: 'running',
      format,
      rows: 0,
      startedAt: Date.now(),
      finishedAt: null,
      timeoutMinutes,
      result: null,
      error: null,
      settled: false,
      delivered: false,
      cancelRequested: false,
      abort: null,
      waiters: new Set(),
      progressCallIds: new Set(),
    };
    exportJobs.set(jobId, job);
    if (exportId) {
      callIdToJobId.set(exportId, jobId);
      pendingExportAborts.delete(exportId);
    }

    handedOff = true;
    startBackgroundExport(job, {
      c, conn, sql, bound, crypt, mode, format, parquet, excelSafe, dir, base, claimed, timeoutMs,
      gzip, compress, extraConns, splitBy: parallel > 1 ? splitColumn : '', autoChosen, notes,
    });

    await waitJob(job, waitSeconds * 1000, exportId);
    if (job.status === 'completed') {
      job.delivered = true;
      return job.result;
    }
    if (job.status === 'failed') throw job.error;
    if (job.status === 'cancelled') throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');
    return formatRunningPayload(job);
  } catch (err) {
    if (!handedOff) {
      if (claimed) {
        try { fs.closeSync(claimed.fd); } catch { /* ignore */ }
        try { fs.unlinkSync(claimed.tmp); } catch { /* ignore */ }
      }
      closeQuietly(c);
      for (const x of extraConns) closeQuietly(x);
    }
    if (cancelled) throw new UserError('导出已取消，未生成文件。', 'EXPORT_CANCELLED');
    throw friendlyError(err, conn, 'read');
  } finally {
    if (exportId) pendingExportAborts.delete(exportId);
  }
}

async function exportStatus(request) {
  pruneExportJobs();
  const p = request.params || {};
  const action = p.action === undefined || p.action === null || p.action === '' ? 'status' : String(p.action);
  if (action !== 'status' && action !== 'cancel') {
    throw new UserError('action 只能是 status 或 cancel。');
  }
  const jobId = typeof p.jobId === 'string' ? p.jobId.trim() : '';
  if (!jobId) {
    if (action === 'cancel') throw new UserError('取消导出需要提供 job_id。');
    const jobs = Array.from(exportJobs.values())
      .sort((a, b) => b.startedAt - a.startedAt)
      .map(jobSummary);
    return {
      kind: 'export_jobs',
      runningCount: jobs.filter((j) => j.status === 'running').length,
      jobs,
    };
  }
  const job = exportJobs.get(jobId);
  if (!job) {
    throw new UserError(`没有找到编号为 ${jobId} 的导出任务（可能已超过保留时间，或插件进程已重启）。`, 'EXPORT_JOB_NOT_FOUND');
  }

  if (action === 'cancel') {
    if (job.status === 'running') {
      if (job.abort) job.abort();
      await waitJob(job, 3000, null);
    }
    if (job.status === 'completed') {
      job.delivered = true;
      return {
        ...job.result,
        note: '取消请求到达时导出已经完成，文件已保存。' + (job.result.note ? ' ' + job.result.note : ''),
      };
    }
    if (job.status === 'failed') throw job.error;
    return formatCancelledPayload(job);
  }

  const waitSeconds = readWaitSeconds(p);
  const callId = typeof p.exportId === 'string' ? p.exportId : null;
  if (job.status === 'running') {
    await waitJob(job, waitSeconds * 1000, callId);
  }
  if (job.status === 'completed') {
    job.delivered = true;
    return job.result;
  }
  if (job.status === 'failed') throw job.error;
  if (job.status === 'cancelled') return formatCancelledPayload(job);
  return formatRunningPayload(job);
}

// main.js 在首次 mysql_export 调用失败（超时、取消）后调用，停止仍在进行的导出并删除未交付文件。
async function exportCancel(request) {
  const id = request.params && request.params.exportId;
  const pending = id ? pendingExportAborts.get(id) : null;
  if (pending) { pending(); return { cancelled: true }; }
  const jobId = id ? callIdToJobId.get(id) : null;
  const job = jobId ? exportJobs.get(jobId) : null;
  if (!job) return { cancelled: false };
  if (job.status === 'running') {
    if (job.abort) job.abort();
    return { cancelled: true };
  }
  // 已经落盘但首次 mysql_export 没把结果交出去（超时/取消）：删掉文件，避免留下没人知道的明文。
  if (job.status === 'completed' && !job.delivered && job.result && job.result.absolutePath) {
    try { fs.unlinkSync(job.result.absolutePath); } catch { /* ignore */ }
    job.status = 'cancelled';
    job.result = null;
    return { cancelled: true, removed: true };
  }
  return { cancelled: false };
}

function cleanupOnExit() {
  for (const job of exportJobs.values()) {
    if (job.status === 'running' && job.abort) {
      try { job.abort(); } catch { /* ignore */ }
    }
  }
  for (const tmp of activeTempPaths) {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
  }
}
process.on('SIGTERM', () => { cleanupOnExit(); process.exit(0); });
process.on('SIGINT', () => { cleanupOnExit(); process.exit(0); });

// ---------- 错误 ----------

function friendlyError(err, conn, kind) {
  if (err instanceof UserError) return err;
  const code = err && err.code;
  const raw = String((err && (err.sqlMessage || err.message)) || '未知错误');
  const where = `${conn.host}:${conn.port}`;
  let message;
  let userCode = code && String(code).startsWith('ER_') ? 'SQL_ERROR' : 'CONNECTION_FAILED';
  switch (code) {
    case 'ER_ACCESS_DENIED_ERROR':
      message = `数据库拒绝登录（${raw}）。请在插件设置里检查用户名和密码。`;
      break;
    case 'ER_BAD_DB_ERROR':
      message = `数据库「${conn.database}」不存在，请在插件设置里检查数据库名。`;
      break;
    case 'ER_DBACCESS_DENIED_ERROR':
    case 'ER_TABLEACCESS_DENIED_ERROR':
    case 'ER_COLUMNACCESS_DENIED_ERROR':
    case 'ER_SPECIFIC_ACCESS_DENIED_ERROR':
      message = `当前数据库账号没有这项权限：${raw}`;
      break;
    case 'ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION':
      message = '这条语句会修改数据，只读查询已拒绝。如确需修改，请改用 mysql_execute。';
      break;
    case 'ECONNREFUSED':
      message = `连不上 ${where}（连接被拒绝）。请确认 MySQL 已启动、主机和端口填写正确。`;
      break;
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      message = `找不到主机「${conn.host}」，请检查主机地址。`;
      break;
    case 'ETIMEDOUT':
      message = `连接 ${where} 超时。请检查网络、防火墙或白名单设置。`;
      break;
    case 'PROTOCOL_SEQUENCE_TIMEOUT':
    case 'ER_QUERY_TIMEOUT':
    case 'ER_QUERY_INTERRUPTED':
      if (kind === 'write') {
        message = '等待超时，插件已断开连接，但这条修改在数据库里可能已经执行或仍在执行，结果未知。请先用 mysql_query 查询确认，不要直接重试。';
        userCode = 'UNKNOWN_OUTCOME';
      } else {
        message = 'SQL 执行超时。请加上 WHERE / LIMIT 缩小范围，或检查是否有锁等待。';
      }
      break;
    case 'PROTOCOL_CONNECTION_LOST':
      if (kind === 'write') {
        message = `与 ${where} 的连接中途断开，这条修改可能已经执行，结果未知。请先用 mysql_query 查询确认，不要直接重试。`;
        userCode = 'UNKNOWN_OUTCOME';
      } else {
        message = `与 ${where} 的连接被断开。请确认主机和端口指向 MySQL 服务、网络可达，以及服务器是否要求加密连接。`;
      }
      break;
    case 'PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED':
      message = 'MySQL 8 的登录方式（caching_sha2_password）在不加密连接上需要服务器公钥才能安全地发送密码。请任选其一：在数据库开启 SSL 并把「加密连接」改成加密；或在插件设置里粘贴服务器公钥（在数据库上执行 SHOW STATUS LIKE \'Caching_sha2_password_rsa_public_key\' 获取）；或把这个账号改为 mysql_native_password 认证。';
      userCode = 'AUTH_NEEDS_PUBLIC_KEY';
      break;
    case 'HANDSHAKE_NO_SSL_SUPPORT':
      message = `这台 MySQL 服务器（${where}）没有开启加密连接（SSL）。请在插件设置里把「加密连接」改成「不加密」，或先在数据库控制台开启 SSL。`;
      break;
    case 'DEPTH_ZERO_SELF_SIGNED_CERT':
    case 'SELF_SIGNED_CERT_IN_CHAIN':
    case 'UNABLE_TO_VERIFY_LEAF_SIGNATURE':
    case 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY':
    case 'CERT_HAS_EXPIRED':
    case 'ERR_TLS_CERT_ALTNAME_INVALID':
      message = `服务器的加密证书没有通过校验（${raw}）。云数据库和 MySQL 自动生成的证书通常不是公共机构签发的，请把「加密连接」改成「加密但不校验证书」。`;
      break;
    case 'HANDSHAKE_SSL_ERROR':
      message = `加密握手失败（${raw}）。请在插件设置里调整「加密连接」选项。`;
      break;
    default:
      message = code && String(code).startsWith('ER_') ? `MySQL 报错：${raw}` : `数据库操作失败：${raw}`;
  }
  const e = new UserError(message, userCode);
  e.mysql = { code, errno: err && err.errno, sqlState: err && err.sqlState };
  return e;
}

// ---------- 分发 ----------

const METHODS = {
  'db/ping': ping,
  'db/schema': schema,
  'db/query': query,
  'db/execute': execute,
  'db/export': exportCsv,
  'db/dictionary': dictionary,
  // 带 -enc 的方法与上面相同，只是宿主会额外注入字段密钥；仅在用到加密字段时使用。
  'db/query-enc': query,
  'db/execute-enc': execute,
  'db/export-enc': exportCsv,
  'db/decrypt-check': decryptCheck,
  'export/status': exportStatus,
  'export/cancel': exportCancel,
};

async function handle(request) {
  const fn = METHODS[request.method];
  if (!fn) {
    reply({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } });
    return;
  }
  try {
    const result = await fn(request);
    reply({ jsonrpc: '2.0', id: request.id, result });
  } catch (err) {
    // 业务错误作为正常结果返回（带 __error），让 main.js 能区分“插件明确报错”和“宿主超时/取消”。
    const userErr = err instanceof UserError ? err : new UserError('插件内部错误：' + String(err && err.message), 'PLUGIN_INTERNAL');
    reply({
      jsonrpc: '2.0',
      id: request.id,
      result: { __error: { message: userErr.message, errorCode: userErr.userCode, mysql: userErr.mysql } },
    });
  }
}

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }
  if (!request || request.id === undefined) return; // 忽略通知
  handle(request);
});
