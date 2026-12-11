// 前端逻辑：纯 DOM，无框架、无内联脚本（CSP 不允许）。
// 所有来自服务端或用户的数据都走 textContent / setAttribute，绝不拼 innerHTML。

const CSRF_HEADERS = { 'Content-Type': 'application/json', 'X-Requested-With': 'we2fa' };

const $ = (id) => document.getElementById(id);

const views = {
  loading: $('view-loading'),
  init: $('view-init'),
  unlock: $('view-unlock'),
  main: $('view-main')
};

const els = {
  lockBtn: $('lock-btn'),
  clockBanner: $('clock-banner'),
  clockBannerText: $('clock-banner-text'),
  errorBanner: $('error-banner'),
  errorBannerText: $('error-banner-text'),
  retryBtn: $('retry-btn'),
  initForm: $('init-form'),
  initToken: $('init-token'),
  initPassword: $('init-password'),
  initPasswordConfirm: $('init-password-confirm'),
  initSubmit: $('init-submit'),
  loginForm: $('login-form'),
  loginPassword: $('login-password'),
  loginSubmit: $('login-submit'),
  loginHint: $('login-hint'),
  toggleAddBtn: $('toggle-add-btn'),
  addPanel: $('add-panel'),
  addForm: $('add-form'),
  addLabel: $('add-label'),
  addSecret: $('add-secret'),
  addIssuer: $('add-issuer'),
  addAccount: $('add-account'),
  addDigits: $('add-digits'),
  addPeriod: $('add-period'),
  addAlgorithm: $('add-algorithm'),
  addSubmit: $('add-submit'),
  addCancel: $('add-cancel'),
  emptyState: $('empty-state'),
  accountList: $('account-list')
};

const state = {
  accounts: [],
  /** 服务端时间与本机时间的差值：serverNow - clientNow */
  clockOffsetMs: 0,
  /** 本次渲染对应的时间戳（服务端时间），用于本地推算倒计时 */
  renderedAtServerMs: 0,
  renderedAtClientMs: 0,
  pendingDeleteId: null,
  refreshTimer: null
};

// ── 视图切换 ────────────────────────────────────────────────────────

function showView(name) {
  for (const [key, node] of Object.entries(views)) {
    node.hidden = key !== name;
  }
  els.lockBtn.hidden = name !== 'main';
  if (name !== 'main') {
    // 离开主界面必须清空 DOM 中的验证码：锁定后页面上不应残留任何码
    els.accountList.replaceChildren();
    state.accounts = [];
    stopRefresh();
    hideError();
    els.clockBanner.hidden = true;
  }
  if (name === 'init') els.initToken.focus();
  if (name === 'unlock') els.loginPassword.focus();
}

// ── 网络 ────────────────────────────────────────────────────────────

async function request(path, { method = 'GET', body } = {}) {
  const init = { method, credentials: 'same-origin', headers: {} };
  if (method !== 'GET') {
    init.headers = CSRF_HEADERS;
    init.body = JSON.stringify(body ?? {});
  }
  const res = await fetch(path, init);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const err = new Error(data?.error || `请求失败（${res.status}）`);
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data;
}

function showError(message, { retry = false } = {}) {
  els.errorBannerText.textContent = message;
  els.retryBtn.hidden = !retry;
  els.errorBanner.hidden = false;
}

function hideError() {
  els.errorBanner.hidden = true;
  els.retryBtn.hidden = true;
}

// ── 时钟偏差 ────────────────────────────────────────────────────────

function updateClockBanner(serverNow) {
  const offset = serverNow - Date.now();
  state.clockOffsetMs = offset;
  const skew = Math.abs(offset);
  if (skew > 20000) {
    els.clockBannerText.textContent =
      `服务器时间与本机相差 ${Math.round(skew / 1000)} 秒，验证码可能无法通过校验。`;
    els.clockBanner.hidden = false;
  } else {
    els.clockBanner.hidden = true;
  }
}

// ── 渲染 ────────────────────────────────────────────────────────────

function createCodeButton(account) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'code-btn';

  if (account.unavailable) {
    btn.disabled = true;
    const span = document.createElement('span');
    span.className = 'code-unavailable';
    span.textContent = '密钥不可用';
    btn.append(span);
    return btn;
  }

  // 3 位一组，便于阅读；分组只影响显示，不影响复制出去的原始值
  const groupSize = Math.ceil(account.code.length / 2);
  const display = document.createElement('span');
  display.textContent = `${account.code.slice(0, groupSize)} ${account.code.slice(groupSize)}`;

  const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  icon.setAttribute('class', 'icon');
  icon.setAttribute('viewBox', '0 0 24 24');
  icon.setAttribute('fill', 'none');
  icon.setAttribute('stroke', 'currentColor');
  icon.setAttribute('stroke-width', '2');
  icon.setAttribute('stroke-linecap', 'round');
  icon.setAttribute('stroke-linejoin', 'round');
  icon.setAttribute('aria-hidden', 'true');
  const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  rect.setAttribute('width', '14');
  rect.setAttribute('height', '14');
  rect.setAttribute('x', '8');
  rect.setAttribute('y', '8');
  rect.setAttribute('rx', '2');
  rect.setAttribute('ry', '2');
  const pathEl = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  pathEl.setAttribute('d', 'M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2');
  icon.append(rect, pathEl);

  btn.append(display, icon);
  btn.title = '点击复制';
  btn.setAttribute('aria-label', `复制 ${account.label} 的验证码`);
  btn.dataset.code = account.code;
  return btn;
}

function createDeleteButton(account) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-sm btn-danger';
  btn.dataset.id = account.id;
  btn.textContent = state.pendingDeleteId === account.id ? '确认删除？' : '删除';
  return btn;
}

function renderAccount(account) {
  const li = document.createElement('li');
  li.className = 'account';
  li.dataset.id = account.id;

  const info = document.createElement('div');
  info.className = 'account-info';

  const name = document.createElement('span');
  name.className = 'account-name';
  name.textContent = account.label;
  info.append(name);

  const subParts = [account.issuer, account.account].filter(Boolean);
  if (subParts.length > 0) {
    const sub = document.createElement('span');
    sub.className = 'account-sub';
    sub.textContent = subParts.join(' · ');
    info.append(sub);
  }

  const codeWrap = document.createElement('div');
  codeWrap.className = 'account-code-wrap';
  codeWrap.append(createCodeButton(account));

  const meta = document.createElement('div');
  meta.className = 'code-meta';

  const remaining = document.createElement('span');
  remaining.className = 'code-remaining';
  remaining.textContent = `${account.remaining}s`;
  remaining.dataset.period = String(account.period);

  const track = document.createElement('div');
  track.className = 'code-track';
  const bar = document.createElement('div');
  bar.className = 'code-bar';
  bar.dataset.period = String(account.period);
  bar.dataset.remaining = String(account.remaining);
  track.append(bar);

  meta.append(remaining, track);
  codeWrap.append(meta);

  const actions = document.createElement('div');
  actions.className = 'account-actions';
  actions.append(createDeleteButton(account));

  li.append(info, codeWrap, actions);
  return li;
}

function renderList(accounts) {
  els.emptyState.hidden = accounts.length > 0;
  els.accountList.replaceChildren(...accounts.map(renderAccount));
}

// ── 倒计时本地推算 ──────────────────────────────────────────────────
// 服务端给的是「这一刻的码 + 剩余秒数」，倒计时由前端按时间差推算，
// 这样不必每秒请求一次；只在跨周期时重新拉取。

function tick() {
  const elapsedMs = Date.now() - state.renderedAtClientMs;
  const serverMs = state.renderedAtServerMs + elapsedMs;

  let needRefresh = false;
  for (const li of els.accountList.children) {
    const bar = li.querySelector('.code-bar');
    const remainingEl = li.querySelector('.code-remaining');
    if (!bar || !remainingEl) continue;
    const period = Number(bar.dataset.period);
    const elapsed = Math.floor(serverMs / 1000) % period;
    const remaining = period - elapsed;
    if (remaining !== Number(bar.dataset.remaining)) {
      if (remaining > Number(bar.dataset.remaining)) needRefresh = true;
      bar.dataset.remaining = String(remaining);
      remainingEl.textContent = `${remaining}s`;
    }
    bar.style.transform = `scaleX(${remaining / period})`;
  }
  if (needRefresh) refreshAccounts();
}

function startRefresh() {
  stopRefresh();
  state.refreshTimer = setInterval(tick, 250);
}

function stopRefresh() {
  if (state.refreshTimer) {
    clearInterval(state.refreshTimer);
    state.refreshTimer = null;
  }
}

async function refreshAccounts() {
  try {
    const data = await request('/api/accounts');
    applyAccounts(data);
    hideError();
  } catch (err) {
    if (err.status === 401) {
      showView('unlock');
      return;
    }
    // 网络失败时保留上一次列表，只提示；不清空界面
    showError(err.message || '连接失败', { retry: true });
  }
}

function applyAccounts(data) {
  state.accounts = data.accounts;
  state.renderedAtServerMs = data.now;
  state.renderedAtClientMs = Date.now();
  updateClockBanner(data.now);
  renderList(data.accounts);
  tick();
}

// ── 启动 ────────────────────────────────────────────────────────────

async function boot() {
  try {
    const s = await request('/api/state');
    if (!s.initialized) {
      showView('init');
      return;
    }
    if (!s.unlocked) {
      showView('unlock');
      return;
    }
    showView('main');
    await refreshAccounts();
    startRefresh();
  } catch (err) {
    showView('unlock');
    showError(err.message || '连接失败', { retry: true });
  }
}

// ── 事件 ────────────────────────────────────────────────────────────

els.initForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  hideError();
  if (els.initPassword.value !== els.initPasswordConfirm.value) {
    showError('两次输入的主密码不一致');
    return;
  }
  els.initSubmit.disabled = true;
  try {
    await request('/api/init', {
      method: 'POST',
      body: { initToken: els.initToken.value.trim(), password: els.initPassword.value }
    });
    els.initForm.reset();
    showView('main');
    await refreshAccounts();
    startRefresh();
  } catch (err) {
    showError(err.message);
  } finally {
    els.initSubmit.disabled = false;
  }
});

els.loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  hideError();
  els.loginHint.textContent = '';
  // 提交后立即禁用：避免双击连发两个登录请求（后者会被计入限速失败次数）
  els.loginSubmit.disabled = true;
  try {
    await request('/api/login', { method: 'POST', body: { password: els.loginPassword.value } });
    els.loginForm.reset();
    showView('main');
    await refreshAccounts();
    startRefresh();
  } catch (err) {
    if (err.payload?.retryAfter) {
      els.loginHint.textContent = `已锁定，请 ${err.payload.retryAfter} 秒后再试。`;
    }
    showError(err.message);
  } finally {
    els.loginSubmit.disabled = false;
  }
});

els.lockBtn.addEventListener('click', async () => {
  try {
    await request('/api/logout', { method: 'POST' });
  } catch {
    // 即使请求失败也在本地切回解锁界面：用户点「锁定」的意图必须立刻生效
  }
  showView('unlock');
});

els.retryBtn.addEventListener('click', () => {
  hideError();
  refreshAccounts();
});

els.toggleAddBtn.addEventListener('click', () => {
  const open = els.addPanel.hidden;
  els.addPanel.hidden = !open;
  els.toggleAddBtn.setAttribute('aria-expanded', String(open));
  if (open) els.addLabel.focus();
});

els.addCancel.addEventListener('click', () => {
  els.addPanel.hidden = true;
  els.toggleAddBtn.setAttribute('aria-expanded', 'false');
  els.addForm.reset();
});

els.addForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  hideError();
  els.addSubmit.disabled = true;
  try {
    const data = await request('/api/accounts', {
      method: 'POST',
      body: {
        label: els.addLabel.value,
        secret: els.addSecret.value,
        issuer: els.addIssuer.value,
        account: els.addAccount.value,
        digits: Number(els.addDigits.value),
        period: Number(els.addPeriod.value),
        algorithm: els.addAlgorithm.value
      }
    });
    els.addForm.reset();
    els.addPanel.hidden = true;
    els.toggleAddBtn.setAttribute('aria-expanded', 'false');
    applyAccounts(data);
  } catch (err) {
    if (err.status === 401) {
      showView('unlock');
      return;
    }
    showError(err.message);
  } finally {
    els.addSubmit.disabled = false;
  }
});

els.accountList.addEventListener('click', async (e) => {
  const codeBtn = e.target.closest('.code-btn');
  if (codeBtn && !codeBtn.disabled) {
    const code = codeBtn.dataset.code;
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      codeBtn.classList.add('copied');
      const label = codeBtn.querySelector('span');
      const original = label.textContent;
      label.textContent = '已复制';
      setTimeout(() => {
        codeBtn.classList.remove('copied');
        label.textContent = original;
      }, 1200);
    } catch {
      showError('复制失败，请手动选择验证码');
    }
    return;
  }

  const delBtn = e.target.closest('.btn-danger');
  if (delBtn) {
    const id = delBtn.dataset.id;
    if (state.pendingDeleteId !== id) {
      // 两步确认：第一次点击只进入待确认态，不发请求
      state.pendingDeleteId = id;
      for (const other of els.accountList.querySelectorAll('.btn-danger')) {
        other.textContent = other.dataset.id === id ? '确认删除？' : '删除';
      }
      return;
    }
    state.pendingDeleteId = null;
    delBtn.disabled = true;
    try {
      await request(`/api/accounts/${id}`, { method: 'DELETE' });
      await refreshAccounts();
    } catch (err) {
      if (err.status === 401) {
        showView('unlock');
        return;
      }
      showError(err.message);
      delBtn.disabled = false;
    }
  }
});

// 标签页切回前台时立即刷新：移动端后台计时器会被节流，倒计时可能已过期
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && !views.main.hidden) {
    refreshAccounts();
  }
});

boot();
