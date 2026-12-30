/* AdSentry 元素移除扩展：后台同步 /api/cosmetic 规则，离线时把新规则暂存在本地。 */
'use strict';

const API_BASE = 'http://127.0.0.1:8787';
const ALARM_NAME = 'adsentry-sync';
const DEFAULT_STATE = { rules: [], pending: [], serverOk: null, lastSync: 0 };

// 串行化所有状态读写，避免同步与用户操作互相覆盖
let chain = Promise.resolve();
function enqueue(fn) {
  const run = chain.then(fn, fn);
  chain = run.catch(function () {});
  return run;
}

async function readState() {
  const st = await chrome.storage.local.get(DEFAULT_STATE);
  return {
    rules: Array.isArray(st.rules) ? st.rules : [],
    pending: Array.isArray(st.pending) ? st.pending : [],
    serverOk: st.serverOk === undefined ? null : st.serverOk,
    lastSync: Number(st.lastSync) || 0
  };
}

async function writeState(patch) {
  await chrome.storage.local.set(patch);
}

function broadcast(message) {
  try {
    chrome.tabs.query({}).then(function (tabs) {
      for (const tab of tabs) {
        if (!tab.id) continue;
        chrome.tabs.sendMessage(tab.id, message).catch(function () {});
      }
    }).catch(function () {});
  } catch (e) { /* ignore */ }
}

async function doSync() {
  const st = await readState();
  let rules = st.rules.slice();
  let pending = st.pending.slice();
  let serverOk = st.serverOk;
  let lastSync = st.lastSync;

  try {
    const resp = await fetch(API_BASE + '/api/cosmetic', { cache: 'no-store' });
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    const data = await resp.json();
    rules = Array.isArray(data.rules) ? data.rules : [];
    serverOk = true;

    const remaining = [];
    for (const item of pending) {
      try {
        const r = await fetch(API_BASE + '/api/cosmetic', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain: item.domain, selector: item.selector })
        });
        if (!r.ok) {
          let msg = 'HTTP ' + r.status;
          try { const j = await r.json(); if (j && j.error) msg = j.error; } catch (e) { /* ignore */ }
          // 服务端明确拒绝的规则不再重试；网络/服务端错误保留待同步
          if (r.status >= 400 && r.status < 500) {
            console.warn('[AdSentry] 丢弃无法同步的本地规则：', item, msg);
            continue;
          }
          remaining.push(item);
          continue;
        }
        const out = await r.json();
        if (out && out.rule && !rules.some(function (x) { return x.id === out.rule.id; })) {
          rules.push(out.rule);
        }
      } catch (e) {
        remaining.push(item);
      }
    }
    pending = remaining;
    lastSync = Date.now();
  } catch (e) {
    serverOk = false;
  }

  const next = { rules: rules, pending: pending, serverOk: serverOk, lastSync: lastSync };
  await writeState(next);
  broadcast({ type: 'state-updated' });
  return next;
}

function syncNow() {
  return enqueue(doSync);
}

async function doAddRule(domain, selector) {
  if (!domain || !selector) {
    return { ok: false, queued: false, error: '缺少站点域名或选择器' };
  }
  try {
    const resp = await fetch(API_BASE + '/api/cosmetic', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: domain, selector: selector })
    });
    if (resp.ok) {
      const data = await resp.json();
      const st = await readState();
      const rules = st.rules.slice();
      if (data.rule && !rules.some(function (x) { return x.id === data.rule.id; })) {
        rules.push(data.rule);
      }
      await writeState({ rules: rules, serverOk: true, lastSync: Date.now() });
      broadcast({ type: 'state-updated' });
      return { ok: true, queued: false, added: !!data.added, rule: data.rule };
    }
    let err = 'HTTP ' + resp.status;
    try { const j = await resp.json(); if (j && j.error) err = j.error; } catch (e) { /* ignore */ }
    if (resp.status >= 500) throw new Error(err);
    return { ok: false, queued: false, error: err };
  } catch (e) {
    // 网络错误 / AdSentry 未启动：暂存本地，等下次同步补交
    const st = await readState();
    const pending = st.pending.slice();
    let item = pending.find(function (x) { return x.domain === domain && x.selector === selector; });
    if (!item) {
      item = {
        id: 'p-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
        domain: domain,
        selector: selector,
        created_at: Date.now() / 1000
      };
      pending.push(item);
    }
    await writeState({ pending: pending, serverOk: false });
    broadcast({ type: 'state-updated' });
    return { ok: true, queued: true, added: true, rule: item };
  }
}

function addRule(domain, selector) {
  return enqueue(function () { return doAddRule(domain, selector); });
}

async function doDeleteRule(ruleId, domain, selector) {
  const st = await readState();
  let rules = st.rules.slice();
  let pending = st.pending.slice();

  // 本地暂存规则（尚未提交到 AdSentry）
  if (typeof ruleId === 'string' && ruleId.indexOf('p-') === 0) {
    const before = pending.length;
    pending = pending.filter(function (x) { return x.id !== ruleId; });
    if (pending.length !== before) {
      await writeState({ pending: pending });
      broadcast({ type: 'state-updated' });
      return { ok: true, deleted: true, local: true };
    }
  }

  let targetId = null;
  if (typeof ruleId === 'number' && isFinite(ruleId)) targetId = ruleId;
  else if (typeof ruleId === 'string' && /^\d+$/.test(ruleId)) targetId = Number(ruleId);

  if (targetId === null && domain && selector) {
    const found = rules.find(function (x) { return x.domain === domain && x.selector === selector; });
    if (found) {
      targetId = found.id;
    } else {
      const p = pending.find(function (x) { return x.domain === domain && x.selector === selector; });
      if (p) {
        pending = pending.filter(function (x) { return x !== p; });
        await writeState({ pending: pending });
        broadcast({ type: 'state-updated' });
        return { ok: true, deleted: true, local: true };
      }
    }
  }
  if (targetId === null) {
    return { ok: false, error: '找不到要删除的规则' };
  }

  try {
    const resp = await fetch(API_BASE + '/api/cosmetic/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: targetId })
    });
    if (!resp.ok) {
      let err = 'HTTP ' + resp.status;
      try { const j = await resp.json(); if (j && j.error) err = j.error; } catch (e) { /* ignore */ }
      return { ok: false, error: err };
    }
    const data = await resp.json();
    rules = rules.filter(function (x) { return x.id !== targetId; });
    await writeState({ rules: rules, serverOk: true });
    broadcast({ type: 'state-updated' });
    return { ok: true, deleted: !!(data && data.deleted), server: true };
  } catch (e) {
    await writeState({ serverOk: false });
    return { ok: false, error: '无法连接 AdSentry，删除失败' };
  }
}

function deleteRule(ruleId, domain, selector) {
  return enqueue(function () { return doDeleteRule(ruleId, domain, selector); });
}

async function handleMessage(msg) {
  switch (msg.type) {
    case 'get-state': {
      const st = await readState();
      if (!st.lastSync || Date.now() - st.lastSync > 10000) {
        syncNow().catch(function () {});
      }
      return { rules: st.rules, pending: st.pending, serverOk: st.serverOk, lastSync: st.lastSync };
    }
    case 'sync-now': {
      return syncNow();
    }
    case 'add-rule':
      return addRule(String(msg.domain || ''), String(msg.selector || ''));
    case 'delete-rule':
      return deleteRule(msg.id, msg.domain, msg.selector);
    default:
      return { ok: false, error: 'unknown message' };
  }
}

chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  if (!msg || !msg.type) return false;
  handleMessage(msg).then(
    function (res) { sendResponse(res); },
    function (err) { sendResponse({ ok: false, error: String(err && err.message || err) }); }
  );
  return true;
});

function ensureAlarm() {
  try {
    chrome.alarms.get(ALARM_NAME).then(function (alarm) {
      if (!alarm) chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 });
    }).catch(function () {});
  } catch (e) { /* ignore */ }
}

chrome.alarms.onAlarm.addListener(function (alarm) {
  if (alarm && alarm.name === ALARM_NAME) syncNow().catch(function () {});
});

chrome.runtime.onInstalled.addListener(function () {
  ensureAlarm();
  syncNow().catch(function () {});
});

chrome.runtime.onStartup.addListener(function () {
  ensureAlarm();
  syncNow().catch(function () {});
});

if (chrome.commands && chrome.commands.onCommand) {
  chrome.commands.onCommand.addListener(function (command) {
    if (command !== 'toggle-picker') return;
    chrome.tabs.query({ active: true, currentWindow: true }).then(function (tabs) {
      const tab = tabs && tabs[0];
      if (!tab || !tab.id) return;
      chrome.storage.local.get({ similar: false }).then(function (opts) {
        chrome.tabs.sendMessage(tab.id, { type: 'toggle-picker', similar: !!opts.similar }).catch(function () {});
      }).catch(function () {});
    }).catch(function () {});
  });
}

ensureAlarm();
