/* AdSentry 元素移除内容脚本：应用隐藏规则 + 元素选取器。 */
(function () {
  'use strict';
  if (window.__adsentryContentLoaded) return;
  window.__adsentryContentLoaded = true;

  const STYLE_ID = 'adsentry-cosmetic-style';
  const UI_PREFIX = 'adsentry-';
  const MAX_SELECTOR_LEN = 1000;

  let serverRules = [];
  let pendingRules = [];
  const localHidden = new Set();

  let picking = false;
  let similarMode = false;
  let hoverEl = null;
  let lastMouse = { x: 0, y: 0 };
  let rafPending = false;

  let pickerBox = null;
  let pickerLabel = null;
  let pickerBanner = null;
  const toastState = { el: null, timer: null };

  // ------------------------------------------------------------ 规则应用

  function siteDomain() {
    return (location.hostname || '').toLowerCase().replace(/^www\./, '');
  }

  function allRules() {
    const out = serverRules.slice();
    for (const r of pendingRules) {
      out.push({ id: r.id, domain: r.domain, selector: r.selector, pending: true });
    }
    return out;
  }

  function ruleApplies(rule) {
    if (!rule || !rule.selector) return false;
    const d = String(rule.domain || '').toLowerCase().replace(/^www\./, '');
    if (d === '*') return true;
    const host = (location.hostname || '').toLowerCase();
    return host === d || host.endsWith('.' + d);
  }

  function isValidSelector(selector) {
    try {
      document.querySelector(selector);
      return true;
    } catch (e) {
      return false;
    }
  }

  function applyStyles() {
    const selectors = [];
    for (const rule of allRules()) {
      if (ruleApplies(rule)) selectors.push(rule.selector);
    }
    for (const s of localHidden) selectors.push(s);

    const seen = Object.create(null);
    const css = selectors.filter(function (s) {
      if (!s || seen[s]) return false;
      seen[s] = true;
      return isValidSelector(s);
    }).map(function (s) {
      return s + ' { display: none !important; }';
    }).join('\n');

    let style = document.getElementById(STYLE_ID);
    if (!style) {
      style = document.createElement('style');
      style.id = STYLE_ID;
      (document.head || document.documentElement).appendChild(style);
    }
    if (style.textContent !== css) style.textContent = css;
  }

  function sendMessage(msg) {
    return new Promise(function (resolve) {
      let done = false;
      const timer = setTimeout(function () {
        if (!done) { done = true; resolve({ ok: false, error: '后台无响应' }); }
      }, 8000);
      try {
        chrome.runtime.sendMessage(msg, function (res) {
          if (done) return;
          done = true;
          clearTimeout(timer);
          const err = chrome.runtime.lastError;
          resolve(err ? { ok: false, error: err.message } : res);
        });
      } catch (e) {
        if (!done) {
          done = true;
          clearTimeout(timer);
          resolve({ ok: false, error: String(e && e.message || e) });
        }
      }
    });
  }

  function refreshRules() {
    sendMessage({ type: 'get-state' }).then(function (res) {
      if (!res) return;
      serverRules = Array.isArray(res.rules) ? res.rules : [];
      pendingRules = Array.isArray(res.pending) ? res.pending : [];
      applyStyles();
    });
  }

  // ------------------------------------------------------------ 选择器生成

  function cssEscape(s) {
    if (window.CSS && typeof window.CSS.escape === 'function') return window.CSS.escape(s);
    return String(s).replace(/[^a-zA-Z0-9_-]/g, function (ch) { return '\\' + ch; });
  }

  function safeToken(s) {
    return typeof s === 'string' && s.length > 0 && s.length <= 48 && /^[A-Za-z_][A-Za-z0-9_-]*$/.test(s);
  }

  function stableClasses(el) {
    const list = Array.from(el.classList || []).filter(function (c) {
      if (!safeToken(c)) return false;
      if (/\d{3,}/.test(c)) return false;
      if (/^[a-f0-9]{8,}$/i.test(c)) return false;
      return true;
    });
    return list.slice(0, 4);
  }

  function queryAll(selector) {
    try {
      return document.querySelectorAll(selector);
    } catch (e) {
      return null;
    }
  }

  function isUnique(selector, el) {
    const list = queryAll(selector);
    return !!(list && list.length === 1 && list[0] === el);
  }

  function capSelector(s) {
    if (!s || s.length > MAX_SELECTOR_LEN) return '';
    return s;
  }

  function buildSelector(el) {
    if (!el || el.nodeType !== 1) return '';
    const tag = el.tagName.toLowerCase();

    if (safeToken(el.id)) {
      const s = '#' + cssEscape(el.id);
      if (isUnique(s, el)) return capSelector(s);
    }

    const classes = stableClasses(el);
    if (classes.length) {
      for (let n = classes.length; n >= 1; n--) {
        const s = tag + '.' + classes.slice(0, n).map(cssEscape).join('.');
        if (isUnique(s, el)) return capSelector(s);
      }
    }

    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      let seg = cur.tagName.toLowerCase();
      if (safeToken(cur.id) && isUnique('#' + cssEscape(cur.id), cur)) {
        parts.unshift('#' + cssEscape(cur.id));
        const sd = parts.join(' > ');
        if (isUnique(sd, el)) return capSelector(sd);
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const sameTag = Array.from(parent.children).filter(function (c) { return c.tagName === cur.tagName; });
        if (sameTag.length > 1) seg += ':nth-of-type(' + (sameTag.indexOf(cur) + 1) + ')';
      }
      parts.unshift(seg);
      const s = parts.join(' > ');
      if (isUnique(s, el)) return capSelector(s);
      if (!parent || cur === document.body) break;
      cur = parent;
    }
    return capSelector(parts.join(' > ')) || capSelector(tag);
  }

  function buildSimilarSelector(el) {
    if (!el || el.nodeType !== 1) return '';
    const tag = el.tagName.toLowerCase();
    const classes = stableClasses(el);
    const candidates = [];
    for (let n = classes.length; n >= 1; n--) {
      candidates.push(tag + '.' + classes.slice(0, n).map(cssEscape).join('.'));
    }
    for (let n = classes.length; n >= 1; n--) {
      candidates.push('.' + classes.slice(0, n).map(cssEscape).join('.'));
    }
    for (const s of candidates) {
      const list = queryAll(s);
      if (list && list.length >= 2 && Array.from(list).indexOf(el) !== -1) {
        return capSelector(s);
      }
    }
    return buildSelector(el);
  }

  // ------------------------------------------------------------ 页面内提示条

  function hideToast() {
    clearTimeout(toastState.timer);
    toastState.timer = null;
    if (toastState.el) toastState.el.style.display = 'none';
  }

  function showToast(text, undoFn, duration) {
    let el = toastState.el;
    if (!el) {
      el = document.createElement('div');
      el.id = UI_PREFIX + 'picker-toast';
      el.style.cssText = 'position:fixed;z-index:2147483647;left:50%;bottom:24px;transform:translateX(-50%);display:none;align-items:center;gap:12px;max-width:min(92vw,760px);background:#1d2939;color:#fff;font:13px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;padding:10px 14px;border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.35);box-sizing:border-box;';
      document.documentElement.appendChild(el);
      toastState.el = el;
    }
    clearTimeout(toastState.timer);
    toastState.timer = null;
    el.innerHTML = '';
    el.style.display = 'flex';

    const span = document.createElement('span');
    span.textContent = text;
    span.style.cssText = 'min-width:0;overflow:hidden;text-overflow:ellipsis;';
    el.appendChild(span);

    if (undoFn) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = '撤销';
      btn.style.cssText = 'flex:0 0 auto;background:#3b5bfd;color:#fff;border:0;border-radius:7px;padding:4px 12px;font-size:12px;cursor:pointer;font-weight:600;';
      btn.addEventListener('click', function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        hideToast();
        undoFn();
      });
      el.appendChild(btn);
    }
    if (duration !== 0) {
      toastState.timer = setTimeout(hideToast, duration || 6000);
    }
  }

  // ------------------------------------------------------------ 元素选取器

  function isOurUI(el) {
    if (!el) return false;
    if (el.id && el.id.indexOf(UI_PREFIX) === 0) return true;
    return !!(el.closest && el.closest('[id^="' + UI_PREFIX + '"]'));
  }

  function ensurePickerUI() {
    if (!pickerBox) {
      pickerBox = document.createElement('div');
      pickerBox.id = UI_PREFIX + 'picker-box';
      pickerBox.style.cssText = 'position:fixed;z-index:2147483647;pointer-events:none;box-sizing:border-box;margin:0;padding:0;border:2px solid #3b5bfd;background:rgba(59,91,253,.16);border-radius:4px;display:none;';
      document.documentElement.appendChild(pickerBox);

      pickerLabel = document.createElement('div');
      pickerLabel.id = UI_PREFIX + 'picker-label';
      pickerLabel.style.cssText = 'position:fixed;z-index:2147483647;pointer-events:none;box-sizing:border-box;background:#1d2939;color:#fff;font:12px/1.4 ui-monospace,Menlo,monospace;padding:4px 8px;border-radius:6px;max-width:460px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:none;box-shadow:0 4px 16px rgba(0,0,0,.25);';
      document.documentElement.appendChild(pickerLabel);

      pickerBanner = document.createElement('div');
      pickerBanner.id = UI_PREFIX + 'picker-banner';
      pickerBanner.style.cssText = 'position:fixed;z-index:2147483647;top:12px;left:50%;transform:translateX(-50%);pointer-events:none;background:linear-gradient(135deg,#3b5bfd,#6a5cff);color:#fff;font:600 13px/1.4 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;padding:8px 18px;border-radius:999px;box-shadow:0 8px 24px rgba(29,41,57,.35);white-space:nowrap;max-width:92vw;overflow:hidden;text-overflow:ellipsis;';
      document.documentElement.appendChild(pickerBanner);
    }
    pickerBox.style.display = 'none';
    pickerLabel.style.display = 'none';
    pickerBanner.style.display = 'block';
    pickerBanner.textContent = '🎯 元素移除模式：移动鼠标选择，点击移除，按 Esc 退出'
      + (similarMode ? '（隐藏同类元素）' : '');
  }

  function hidePickerBox() {
    if (pickerBox) pickerBox.style.display = 'none';
    if (pickerLabel) pickerLabel.style.display = 'none';
  }

  function updateHoverFromPoint() {
    if (!picking) return;
    let el = null;
    try {
      el = document.elementFromPoint(lastMouse.x, lastMouse.y);
    } catch (e) {
      el = null;
    }
    if (!el || el.nodeType !== 1 || el === document.documentElement || el === document.body || isOurUI(el)) {
      hoverEl = null;
      hidePickerBox();
      return;
    }
    hoverEl = el;
    const rect = el.getBoundingClientRect();
    pickerBox.style.display = 'block';
    pickerBox.style.left = rect.left + 'px';
    pickerBox.style.top = rect.top + 'px';
    pickerBox.style.width = Math.max(1, rect.width) + 'px';
    pickerBox.style.height = Math.max(1, rect.height) + 'px';

    const selector = similarMode ? buildSimilarSelector(el) : buildSelector(el);
    pickerLabel.textContent = selector || el.tagName.toLowerCase();
    pickerLabel.style.display = 'block';
    let lx = rect.left;
    if (lx + 460 > window.innerWidth) lx = Math.max(4, window.innerWidth - 470);
    if (lx < 4) lx = 4;
    let ly = rect.top - 28;
    if (ly < 4) ly = Math.min(window.innerHeight - 26, rect.bottom + 4);
    pickerLabel.style.left = lx + 'px';
    pickerLabel.style.top = ly + 'px';
  }

  function onMouseMove(e) {
    if (!picking) return;
    lastMouse.x = e.clientX;
    lastMouse.y = e.clientY;
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(function () {
      rafPending = false;
      updateHoverFromPoint();
    });
  }

  function swallow(e) {
    if (!picking) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.stopImmediatePropagation) e.stopImmediatePropagation();
  }

  function onKeyDown(e) {
    if (!picking) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      stopPicker();
      showToast('已退出元素移除模式', null, 1800);
    }
  }

  function onClick(e) {
    if (!picking) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.stopImmediatePropagation) e.stopImmediatePropagation();
    if (e.button !== 0) return;
    lastMouse.x = e.clientX;
    lastMouse.y = e.clientY;
    updateHoverFromPoint();
    const el = hoverEl;
    if (!el) return;
    pickElement(el);
  }

  function startPicker(similar) {
    hideToast();
    if (picking) stopPicker();
    similarMode = !!similar;
    picking = true;
    ensurePickerUI();
    window.addEventListener('mousemove', onMouseMove, true);
    window.addEventListener('mousedown', swallow, true);
    window.addEventListener('mouseup', swallow, true);
    window.addEventListener('pointerdown', swallow, true);
    window.addEventListener('pointerup', swallow, true);
    window.addEventListener('auxclick', swallow, true);
    window.addEventListener('contextmenu', swallow, true);
    window.addEventListener('click', onClick, true);
    window.addEventListener('keydown', onKeyDown, true);
    window.addEventListener('scroll', updateHoverFromPoint, true);
    window.addEventListener('resize', updateHoverFromPoint, true);
  }

  function stopPicker() {
    if (!picking) return;
    picking = false;
    hoverEl = null;
    window.removeEventListener('mousemove', onMouseMove, true);
    window.removeEventListener('mousedown', swallow, true);
    window.removeEventListener('mouseup', swallow, true);
    window.removeEventListener('pointerdown', swallow, true);
    window.removeEventListener('pointerup', swallow, true);
    window.removeEventListener('auxclick', swallow, true);
    window.removeEventListener('contextmenu', swallow, true);
    window.removeEventListener('click', onClick, true);
    window.removeEventListener('keydown', onKeyDown, true);
    window.removeEventListener('scroll', updateHoverFromPoint, true);
    window.removeEventListener('resize', updateHoverFromPoint, true);
    hidePickerBox();
    if (pickerBanner) pickerBanner.style.display = 'none';
  }

  async function pickElement(el) {
    const selector = similarMode ? buildSimilarSelector(el) : buildSelector(el);
    stopPicker();
    if (!selector) {
      showToast('无法为该元素生成选择器（层级过深），请换一个元素试试', null, 4000);
      return;
    }
    localHidden.add(selector);
    applyStyles();
    showToast('已移除元素，正在保存规则…', null, 0);

    const res = await sendMessage({
      type: 'add-rule',
      domain: siteDomain(),
      selector: selector
    });
    const rule = res && res.rule ? res.rule : null;
    const ruleId = rule ? rule.id : null;

    const undo = async function () {
      localHidden.delete(selector);
      applyStyles();
      if (ruleId !== null && ruleId !== undefined) {
        const del = await sendMessage({
          type: 'delete-rule', id: ruleId, domain: siteDomain(), selector: selector
        });
        if (!del || !del.ok) {
          showToast('撤销失败：' + ((del && del.error) || '未知错误'), null, 4000);
        }
      }
      refreshRules();
    };

    if (res && res.ok) {
      if (res.queued) {
        showToast('已移除元素；未连接 AdSentry，规则已暂存，连接后自动同步', undo, 8000);
      } else {
        showToast('已移除元素并保存规则（' + (siteDomain() || location.hostname) + '）', undo, 6000);
      }
    } else {
      showToast('已移除元素，但保存规则失败：' + ((res && res.error) || '未知错误'), undo, 8000);
    }
    refreshRules();
  }

  // ------------------------------------------------------------ 消息通道

  try {
    chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
      if (!msg || !msg.type) return false;
      if (msg.type === 'state-updated') {
        refreshRules();
        sendResponse({ ok: true });
        return false;
      }
      if (msg.type === 'start-picker') {
        startPicker(!!msg.similar);
        sendResponse({ ok: true, active: true });
        return false;
      }
      if (msg.type === 'stop-picker') {
        stopPicker();
        sendResponse({ ok: true, active: false });
        return false;
      }
      if (msg.type === 'toggle-picker') {
        if (picking) stopPicker();
        else startPicker(!!msg.similar);
        sendResponse({ ok: true, active: picking });
        return false;
      }
      if (msg.type === 'picker-status') {
        sendResponse({ active: picking, similar: similarMode });
        return false;
      }
      return false;
    });
  } catch (e) { /* 扩展环境失效 */ }

  refreshRules();
})();
