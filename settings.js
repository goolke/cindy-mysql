// 设置页：连接信息和加密字段列表存 /kv（不含任何密钥）；
// 数据库密码和字段密钥只经 /secrets 交给宿主保险库，读不回原文。
const CHANNEL = 'mysql-vault';
const $ = (id) => document.getElementById(id);

function setStatus(el, text, kind) {
  el.textContent = text || '';
  el.className = 'status' + (kind ? ' ' + kind : '');
}

async function readKv() {
  const res = await fetch('/kv');
  if (!res.ok) throw new Error('读取设置失败（' + res.status + '）');
  return res.json();
}

// /kv 是整体覆盖：先读旧值再合并写回；多次保存排队执行，避免互相覆盖。
let kvQueue = Promise.resolve();
function writeKv(patch) {
  const run = kvQueue.then(async () => {
    const cfg = await readKv(); // 读取失败直接报错，不会用空对象覆盖已有设置
    Object.assign(cfg, patch);
    return fetch('/kv', { method: 'PUT', body: JSON.stringify(cfg) });
  });
  kvQueue = run.catch(() => {});
  return run;
}

async function safeWrite(patch, statusEl) {
  try {
    const res = await writeKv(patch);
    return res;
  } catch (err) {
    setStatus(statusEl, String(err.message || err), 'err');
    return null;
  }
}

// ---------- 连接信息 ----------

async function loadConfig() {
  let cfg = {};
  try { cfg = await readKv(); } catch (err) { setStatus($('connStatus'), String(err.message || err), 'err'); }
  $('serverPublicKey').value = cfg.serverPublicKey || '';
  $('host').value = cfg.host || '';
  $('port').value = cfg.port ? String(cfg.port) : '';
  $('user').value = cfg.user || '';
  $('database').value = cfg.database || '';
  $('ssl').value = cfg.ssl || 'off';
  $('encCols').value = Array.isArray(cfg.encryptedColumns) ? cfg.encryptedColumns.join('\n') : '';
  $('b64Style').value = cfg.base64Style === 'plain' ? 'plain' : 'mysql';
  $('extraDbs').value = Array.isArray(cfg.extraDatabases) ? cfg.extraDatabases.join('\n') : '';
  $('guideTable').value = cfg.guideTable || '';
}

async function saveConn() {
  const port = $('port').value.trim();
  if (port && !/^\d{1,5}$/.test(port)) {
    setStatus($('connStatus'), '端口只能是数字', 'err');
    return false;
  }
  const host = $('host').value.trim();
  if (/[\s/@]/.test(host)) {
    setStatus($('connStatus'), '主机只填地址，不要带协议、用户名或密码', 'err');
    return false;
  }
  const pub = $('serverPublicKey').value.trim();
  if (pub && !/^-----BEGIN PUBLIC KEY-----[\s\S]+-----END PUBLIC KEY-----$/.test(pub)) {
    setStatus($('connStatus'), '服务器公钥格式不对，应以 -----BEGIN PUBLIC KEY----- 开头、-----END PUBLIC KEY----- 结尾', 'err');
    return false;
  }
  const dbs = $('extraDbs').value.split(/[\n,，]/).map((s) => s.trim().replace(/`/g, '')).filter(Boolean);
  const badDb = dbs.filter((s) => !/^[A-Za-z0-9_$\u0080-\uffff-]{1,64}$/.test(s));
  if (badDb.length) {
    setStatus($('connStatus'), '额外可查看的库名格式不对：' + badDb.join('、'), 'err');
    return false;
  }
  const guide = $('guideTable').value.trim().replace(/`/g, '');
  if (guide && !/^[^.\s]+\.[^.\s]+$/.test(guide)) {
    setStatus($('connStatus'), '数据字典请写成「库名.表名」', 'err');
    return false;
  }
  const extraDatabases = [...new Set(dbs)].slice(0, 20);
  $('extraDbs').value = extraDatabases.join('\n');
  const res = await safeWrite({
    extraDatabases,
    guideTable: guide,
    host,
    port: port ? Number(port) : 3306,
    user: $('user').value.trim(),
    database: $('database').value.trim(),
    ssl: $('ssl').value,
    serverPublicKey: pub,
  }, $('connStatus'));
  if (!res) return false;
  setStatus($('connStatus'), res.ok ? '已保存' : '保存失败（' + res.status + '）', res.ok ? 'ok' : 'err');
  return res.ok;
}

// ---------- 加密字段列表 ----------

async function saveEnc() {
  const lines = $('encCols').value.split(/[\n,，]/).map((s) => s.trim().replace(/`/g, '')).filter(Boolean);
  const bad = lines.filter((s) => !/^[^.\s]+\.[^.\s]+$/.test(s));
  if (bad.length) {
    setStatus($('encStatus'), '格式不对：' + bad.join('、') + '，请写成「表名.字段名」', 'err');
    return false;
  }
  const unique = [...new Set(lines)].slice(0, 50);
  const res = await safeWrite({ encryptedColumns: unique, base64Style: $('b64Style').value }, $('encStatus'));
  if (!res) return false;
  $('encCols').value = unique.join('\n');
  setStatus($('encStatus'), res.ok ? '已保存 ' + unique.length + ' 个字段' : '保存失败（' + res.status + '）', res.ok ? 'ok' : 'err');
  return res.ok;
}

// ---------- 保险库里的密钥（只写，读不回原文） ----------

const SECRETS = {
  db_password: { state: 'pwState', input: 'password', status: 'pwStatus', name: '密码' },
  field_key: { state: 'keyState', input: 'fieldKey', status: 'keyStatus', name: '密钥' },
};

async function loadSecretStates() {
  let list = [];
  try { list = await (await fetch('/secrets')).json(); } catch { /* 下面按未知处理 */ }
  for (const [key, ui] of Object.entries(SECRETS)) {
    const el = $(ui.state);
    const item = Array.isArray(list) ? list.find((s) => s.key === key) : null;
    if (!Array.isArray(list)) {
      el.textContent = '无法读取' + ui.name + '状态';
      el.className = 'pw-state';
    } else if (item && item.saved) {
      el.textContent = item.tail ? '已保存（末尾 ' + item.tail + '）' : '已保存';
      el.className = 'pw-state saved';
    } else {
      el.textContent = '还没有保存' + ui.name;
      el.className = 'pw-state missing';
    }
  }
}

async function saveSecret(key) {
  const ui = SECRETS[key];
  const input = $(ui.input);
  const value = input.value;
  if (!value) { setStatus($(ui.status), '请先输入' + ui.name, 'err'); return; }
  try {
    const res = await fetch('/secrets/' + key, { method: 'PUT', body: JSON.stringify({ value }) });
    setStatus($(ui.status), res.ok ? ui.name + '已保存到 Cindy 保险库' : '保存失败（' + res.status + '）', res.ok ? 'ok' : 'err');
  } catch (err) {
    setStatus($(ui.status), '保存失败：' + String((err && err.message) || err), 'err');
  } finally {
    input.value = ''; // 无论成败都清空，不在页面里保留
  }
  loadSecretStates();
}

async function clearSecret(key) {
  const ui = SECRETS[key];
  try {
    const res = await fetch('/secrets/' + key, { method: 'DELETE' });
    setStatus($(ui.status), res.ok ? ui.name + '已清除' : '清除失败（' + res.status + '）', res.ok ? 'ok' : 'err');
  } catch (err) {
    setStatus($(ui.status), '清除失败：' + String((err && err.message) || err), 'err');
  }
  loadSecretStates();
}

// ---------- 经插件后台测试：唤醒后台，BroadcastChannel 发请求，按 reqId 重发直到收到回执 ----------

const channel = new BroadcastChannel(CHANNEL);
const pending = new Map();

channel.onmessage = (event) => {
  const data = event.data || {};
  if (data.type !== 'test-result') return;
  const done = pending.get(data.reqId);
  if (done) done(data);
};

async function askBackground(type) {
  try { await fetch('/wake'); } catch { /* 已在运行时忽略 */ }
  const reqId = type + '-' + Date.now() + '-' + Math.random().toString(36).slice(2);
  return new Promise((resolve) => {
    const send = () => channel.postMessage({ type, reqId });
    // 后台刚唤醒时可能还没开始监听，前几秒每 600ms 重发一次；后台按 reqId 去重。
    let tries = 0;
    const timer = setInterval(() => { if (++tries > 10) clearInterval(timer); else send(); }, 600);
    const stop = setTimeout(() => finish({ ok: false, message: '等待超时：插件后台没有响应，请稍后再试。' }), 100000);
    function finish(data) { clearInterval(timer); clearTimeout(stop); pending.delete(reqId); resolve(data); }
    pending.set(reqId, finish);
    send();
  });
}

async function testConnection() {
  const btn = $('test');
  const out = $('testResult');
  out.hidden = true;
  if (!(await saveConn())) { setStatus($('testStatus'), '请先修正连接信息', 'err'); return; }
  btn.disabled = true;
  setStatus($('testStatus'), '连接中…');
  const result = await askBackground('test-connection');
  btn.disabled = false;
  if (result.ok) {
    const r = result.result || {};
    setStatus($('testStatus'), '连接成功', 'ok');
    const lines = [
      '服务器：' + (r.server || ''),
      'MySQL 版本：' + (r.version || ''),
      '当前数据库：' + (r.database || ''),
      '登录账号：' + (r.account || ''),
      '加密连接：' + (r.tls ? '是' : '否'),
    ];
    if (Array.isArray(r.grants) && r.grants.length) lines.push('', '账号权限：', ...r.grants);
    if (Array.isArray(r.warnings) && r.warnings.length) lines.push('', '⚠ 权限风险：', ...r.warnings.map((w) => '· ' + w));
    if (r.reminder) lines.push('', '提示：' + r.reminder);
    out.textContent = lines.join('\n');
  } else {
    setStatus($('testStatus'), '连接失败', 'err');
    out.textContent = result.message || '未知错误';
  }
  out.hidden = false;
}

async function testDecrypt() {
  const btn = $('testDec');
  const out = $('testDecResult');
  out.hidden = true;
  if (!(await saveEnc())) { setStatus($('testDecStatus'), '请先修正字段列表', 'err'); return; }
  btn.disabled = true;
  setStatus($('testDecStatus'), '测试中…');
  const result = await askBackground('test-decrypt');
  btn.disabled = false;
  if (result.ok) {
    const r = result.result || {};
    const items = Array.isArray(r.results) ? r.results : [];
    const allOk = items.length > 0 && items.every((x) => x.ok);
    setStatus($('testDecStatus'), allOk ? '解密成功' : '部分字段没有通过', allOk ? 'ok' : 'err');
    const lines = ['加密模式：' + (r.mode || ''), ''].concat(items.map((x) =>
      (x.ok ? '✓ ' : '✗ ') + x.column + '：' + (x.sample ? '样例 ' + x.sample + '（已打码）' : (x.message || '')),
    ));
    if (r.base64Format && r.base64Format !== r.base64Configured) {
      lines.push('', '⚠ 库里的密文看起来是「' + (r.base64Format === 'plain' ? '不换行' : 'MySQL 每 76 字符换行') + '」格式，和当前设置不一致，按加密字段筛选长值时会匹配不到。建议把「密文的 Base64 格式」改过来。');
    }
    out.textContent = lines.join('\n');
  } else {
    setStatus($('testDecStatus'), '测试失败', 'err');
    out.textContent = result.message || '未知错误';
  }
  out.hidden = false;
}

// ---------- 绑定 ----------

$('saveConn').addEventListener('click', saveConn);
$('savePw').addEventListener('click', () => saveSecret('db_password'));
$('clearPw').addEventListener('click', () => clearSecret('db_password'));
$('password').addEventListener('keydown', (e) => { if (e.key === 'Enter') saveSecret('db_password'); });
$('saveEnc').addEventListener('click', saveEnc);
$('saveKey').addEventListener('click', () => saveSecret('field_key'));
$('clearKey').addEventListener('click', () => clearSecret('field_key'));
$('fieldKey').addEventListener('keydown', (e) => { if (e.key === 'Enter') saveSecret('field_key'); });
$('test').addEventListener('click', testConnection);
$('testDec').addEventListener('click', testDecrypt);

loadConfig();
loadSecretStates();
