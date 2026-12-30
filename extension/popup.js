/* AdSentry 元素移除扩展弹窗 */
(function () {
  'use strict';

  const API_BASE = 'http://127.0.0.1:8787';
  const $ = function (id) { return document.getElementById(id); };

  let activeTab = null;
  let site = '';
  let pickerActive = false;
  let state = { rules: [], pending: [], serverOk: null };

  function normalizeSite(hostname) {
    return String(hostname || '').toLowerCase().replace(/^www\./, '');
  }

  function ruleMatchesSite(rule, host) {
    const d = String(rule.domain || '').toLowerCase().replace(/^www\./, '');
    if (d === '*') return true;
    if (!host) return false;
    return host === d || host.endsWith('.' + d);
  }

  function sendBg(msg) {
    return new Promise(function (resolve) {
      try {
        chrome.runtime.sendMessage(msg, function (res) {
          if (chrome.runtime.lastError) resolve(null);
          else resolve(res);
        });
      } catch (e) {
        resolve(null);
      }
    });
  }

  function sendTab(msg) {
    return new Promise(function (resolve) {
      if (!activeTab || !activeTab.id) return resolve(null);
      try {
        chrome.tabs.sendMessage(activeTab.id, msg, function (res) {
          if (chrome.runtime.lastError) resolve(null);
          else resolve(res);
        });
      } catch (e) {
        resolve(null);
      }
    });
  }

  async function ensureContent() {
    const status = await sendTab({ type: 'picker-status' });
    if (status) return true;
    try {
      await chrome.scripting.executeScript({ target: { tabId: activeTab.id }, files: ['content.js'] });
    } catch (e) {
      return false;
    }
    const again = await sendTab({ type: 'picker-status' });
    return !!again;
  }

  function setMsg(text) {
    $('msg').textContent = text || '';
  }

  function updatePickBtn() {
    const btn = $('pick');
    if (!site) {
      btn.disabled = true;
      btn.textContent = '当前页面不支持';
      btn.classList.remove('active');
      return;
    }
    btn.disabled = false;
    btn.classList.toggle('active', pickerActive);
    btn.textContent = pickerActive ? '退出元素移除模式' : '进入元素移除模式';
  }

  function render() {
    const conn = $('conn');
    const pendingCount = (state.pending || []).length;
    if (state.serverOk === true) {
      conn.className = 'conn ok';
      conn.textContent = '已连接 AdSentry · 已同步 ' + (state.rules || []).length + ' 条规则'
        + (pendingCount ? '，另有 ' + pendingCount + ' 条待同步' : '');
    } else if (state.serverOk === false) {
      conn.className = 'conn off';
      conn.textContent = '未连接 AdSentry（http://127.0.0.1:8787）· 新规则会先暂存本地，连上后自动同步';
    } else {
      conn.className = 'conn';
      conn.textContent = '正在连接 AdSentry…';
    }

    const all = [];
    for (const r of state.rules || []) all.push(r);
    for (const r of state.pending || []) all.push({ id: r.id, domain: r.domain, selector: r.selector, pending: true });

    const shown = all.filter(function (r) { return ruleMatchesSite(r, site); })
      .sort(function (a, b) { return (b.id > a.id ? 1 : (b.id < a.id ? -1 : 0)); });

    $('count').textContent = shown.length ? (shown.length + ' 条') : '';
    const box = $('rules');
    box.innerHTML = '';
    if (!shown.length) {
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = site
        ? '当前站点还没有元素移除规则。点上方按钮进入移除模式，在网页上点选要移除的广告元素。'
        : '只支持 http/https 网页。';
      box.appendChild(empty);
      return;
    }

    for (const rule of shown) {
      const row = document.createElement('div');
      row.className = 'rule';

      const dom = document.createElement('span');
      dom.className = 'domain';
      dom.textContent = rule.domain;
      dom.title = rule.domain;
      row.appendChild(dom);

      const sel = document.createElement('span');
      sel.className = 'selector';
      sel.textContent = rule.selector;
      sel.title = rule.selector;
      row.appendChild(sel);

      if (rule.pending) {
        const pend = document.createElement('span');
        pend.className = 'pending';
        pend.textContent = '待同步';
        row.appendChild(pend);
      }

      const del = document.createElement('button');
      del.type = 'button';
      del.textContent = '删除';
      del.addEventListener('click', async function () {
        del.disabled = true;
        setMsg('');
        const res = await sendBg({
          type: 'delete-rule', id: rule.id, domain: rule.domain, selector: rule.selector
        });
        if (!res || !res.ok) {
          setMsg('删除失败：' + ((res && res.error) || '未知错误'));
          del.disabled = false;
          return;
        }
        await refreshState(true);
      });
      row.appendChild(del);

      box.appendChild(row);
    }
  }

  async function refreshState(forceSync) {
    const res = await sendBg(forceSync ? { type: 'sync-now' } : { type: 'get-state' });
    if (res) {
      state = {
        rules: Array.isArray(res.rules) ? res.rules : [],
        pending: Array.isArray(res.pending) ? res.pending : [],
        serverOk: res.serverOk === undefined ? null : res.serverOk
      };
    }
    render();
  }

  async function init() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs && tabs[0];

    let url = null;
    try {
      url = new URL(activeTab && activeTab.url || '');
    } catch (e) {
      url = null;
    }
    if (url && (url.protocol === 'http:' || url.protocol === 'https:')) {
      site = normalizeSite(url.hostname);
      $('site').textContent = '当前站点：' + site;
    } else {
      site = '';
      $('site').textContent = '当前页面不支持（仅支持 http/https 网页）';
    }
    updatePickBtn();

    const opts = await chrome.storage.local.get({ similar: false });
    $('similar').checked = !!opts.similar;

    await refreshState(false);

    if (site) {
      const ok = await ensureContent();
      if (ok) {
        const status = await sendTab({ type: 'picker-status' });
        pickerActive = !!(status && status.active);
        updatePickBtn();
      } else {
        setMsg('无法在当前页面注入脚本，请刷新页面后重试');
      }
    }

    // 打开弹窗时顺便同步一次最新规则
    refreshState(true);
  }

  $('pick').addEventListener('click', async function () {
    if (!site) return;
    setMsg('');
    const ok = await ensureContent();
    if (!ok) {
      setMsg('无法在当前页面注入脚本，请刷新页面后重试');
      return;
    }
    const similar = $('similar').checked;
    const msg = pickerActive ? { type: 'stop-picker' } : { type: 'start-picker', similar: similar };
    const res = await sendTab(msg);
    if (!res) {
      setMsg('操作失败，请刷新当前页面后重试');
      return;
    }
    pickerActive = !pickerActive;
    updatePickBtn();
    if (pickerActive) window.close();
  });

  $('similar').addEventListener('change', function (e) {
    chrome.storage.local.set({ similar: !!e.target.checked });
  });

  $('sync').addEventListener('click', async function () {
    setMsg('');
    await refreshState(true);
  });

  $('open').addEventListener('click', function () {
    chrome.tabs.create({ url: API_BASE });
    window.close();
  });

  init();
})();
