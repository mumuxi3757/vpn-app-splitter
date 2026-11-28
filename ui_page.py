# -*- coding: utf-8 -*-
"""高分屏超清极简现代桌面 UI（真实软件高清图标 + 运行中优先/按状态排序/A-Z 多维排序）。"""

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>应用级 VPN 智能分流器</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: #131822;
    --card: #1a2130;
    --card-hover: #222b3f;
    --border: rgba(255, 255, 255, 0.10);
    --text: #ffffff;
    --text-sub: #cbd5e1;
    --text-dim: #94a3b8;

    --c-global: #00e5be;
    --c-cn: #3b82f6;
    --c-direct: #f59e0b;
    --c-danger: #ef4444;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: "Microsoft YaHei UI", "Segoe UI", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
    overflow: hidden;
    user-select: none;
  }

  .wrap {
    max-width: 1080px;
    margin: 0 auto;
    height: 100vh;
    display: flex;
    flex-direction: column;
    padding: 16px 20px;
    gap: 12px;
  }

  /* 顶部卡片 */
  .header {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 14px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }
  .title-row {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .title-row h1 {
    font-size: 20px;
    font-weight: 700;
    letter-spacing: 0.2px;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 4px 12px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 600;
    background: rgba(0, 229, 190, 0.15);
    color: var(--c-global);
    border: 1px solid rgba(0, 229, 190, 0.35);
  }
  .badge.paused {
    background: rgba(245, 158, 11, 0.15);
    color: var(--c-direct);
    border-color: rgba(245, 158, 11, 0.35);
  }
  .dot {
    width: 8px; height: 8px; border-radius: 50%; background: currentColor;
  }
  .sub-info {
    margin-top: 6px;
    font-size: 13px;
    color: var(--text-sub);
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
  }

  .top-btns {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }
  .btn {
    border: 1px solid var(--border);
    background: #1e2636;
    color: var(--text);
    padding: 8px 14px;
    border-radius: 10px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s;
    font-family: inherit;
    white-space: nowrap;
  }
  .btn:hover { background: #29344a; border-color: rgba(255,255,255,0.22); }
  .btn-preset {
    background: linear-gradient(135deg, #2563eb, #0d9488);
    border: none;
    color: #fff;
  }
  .btn-preset:hover { filter: brightness(1.1); }
  .btn-danger {
    background: rgba(239, 68, 68, 0.16);
    border-color: rgba(239, 68, 68, 0.38);
    color: #fca5a5;
  }
  .btn-danger:hover { background: rgba(239, 68, 68, 0.28); color: #fff; }

  /* 提示条 */
  .notice-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 10px 16px;
    border-radius: 12px;
    background: rgba(0, 229, 190, 0.08);
    border: 1px solid rgba(0, 229, 190, 0.26);
    font-size: 13px;
    color: #a7f3d0;
  }
  .notice-bar.offline {
    background: rgba(245, 158, 11, 0.12);
    border-color: rgba(245, 158, 11, 0.35);
    color: #fde68a;
  }
  .switch-wrap {
    display: inline-flex;
    align-items: center;
    gap: 9px;
    cursor: pointer;
    color: var(--text);
    font-size: 13px;
    font-weight: 600;
    white-space: nowrap;
  }
  .switch {
    position: relative;
    width: 40px; height: 22px;
    background: #334155;
    border-radius: 999px;
    transition: 0.2s;
  }
  .switch::after {
    content: "";
    position: absolute;
    top: 3px; left: 3px;
    width: 16px; height: 16px;
    border-radius: 50%;
    background: #fff;
    transition: 0.2s;
  }
  .switch.on { background: var(--c-global); }
  .switch.on::after { transform: translateX(18px); }

  /* 核心应用列表面板 */
  .main-panel {
    flex: 1;
    min-height: 0;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 16px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .toolbar {
    padding: 12px 18px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .toolbar-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .filter-tabs, .sort-bar {
    display: inline-flex;
    align-items: center;
    background: #0b0e14;
    padding: 4px;
    border-radius: 10px;
    border: 1px solid var(--border);
    gap: 4px;
  }
  .tab-btn, .sort-btn {
    border: none;
    background: transparent;
    color: var(--text-dim);
    padding: 6px 12px;
    border-radius: 8px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    font-family: inherit;
    transition: all 0.15s;
    white-space: nowrap;
  }
  .tab-btn:hover, .sort-btn:hover { color: #fff; background: rgba(255,255,255,0.05); }
  .tab-btn.active {
    background: #232d42;
    color: #fff;
  }
  .sort-btn.active {
    background: rgba(59, 130, 246, 0.25);
    color: #93c5fd;
    box-shadow: inset 0 0 0 1px rgba(59, 130, 246, 0.45);
  }
  .sort-label {
    font-size: 12px;
    color: var(--text-dim);
    padding: 0 6px 0 8px;
    font-weight: 600;
  }

  .search-area {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .search-input {
    width: 220px;
    background: #0b0e14;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 7px 12px;
    color: #fff;
    font-size: 13px;
    outline: none;
    font-family: inherit;
  }
  .search-input:focus { border-color: var(--c-global); }

  .app-list {
    flex: 1;
    overflow-y: auto;
    padding: 12px 18px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .app-list::-webkit-scrollbar { width: 8px; }
  .app-list::-webkit-scrollbar-thumb {
    background: rgba(255, 255, 255, 0.16);
    border-radius: 99px;
  }

  .app-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 11px 16px;
    border-radius: 12px;
    background: var(--card);
    border: 1px solid var(--border);
    transition: background 0.15s, border-color 0.15s;
  }
  .app-row:hover {
    background: var(--card-hover);
    border-color: rgba(255, 255, 255, 0.20);
  }

  .app-left {
    display: flex;
    align-items: center;
    gap: 14px;
    min-width: 0;
  }
  .app-icon-box {
    width: 42px;
    height: 42px;
    border-radius: 11px;
    background: rgba(255, 255, 255, 0.06);
    border: 1px solid rgba(255, 255, 255, 0.10);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    overflow: hidden;
    padding: 3px;
  }
  .app-icon {
    width: 34px;
    height: 34px;
    object-fit: contain;
    border-radius: 7px;
  }
  .app-title {
    font-size: 15.5px;
    font-weight: 700;
    color: #ffffff;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .app-sub {
    margin-top: 3px;
    font-size: 12.5px;
    color: var(--text-dim);
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .az-pill {
    font-size: 10.5px;
    font-weight: 700;
    color: #94a3b8;
    background: rgba(255,255,255,0.07);
    padding: 1px 6px;
    border-radius: 5px;
  }
  .run-tag {
    color: #4ade80;
    font-weight: 600;
  }
  .run-tag.off { color: #64748b; font-weight: 400; }

  .seg-ctrl {
    display: inline-flex;
    background: #0b0e14;
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 4px;
    gap: 4px;
    flex-shrink: 0;
  }
  .seg-btn {
    border: none;
    background: transparent;
    color: var(--text-sub);
    padding: 8px 14px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.18s;
    font-family: inherit;
    white-space: nowrap;
  }
  .seg-btn:hover { background: rgba(255,255,255,0.06); color: #fff; }
  .seg-btn.active-GLOBAL {
    background: var(--c-global);
    color: #031714;
  }
  .seg-btn.active-CN_DIRECT {
    background: var(--c-cn);
    color: #ffffff;
  }
  .seg-btn.active-DIRECT {
    background: var(--c-direct);
    color: #1f1102;
  }

  /* 底部状态条 */
  .footer {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 11px 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    font-size: 13px;
  }
  .footer-left {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .stats-line {
    color: var(--text-sub);
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }
  .ip-result {
    color: #93c5fd;
    font-size: 12.5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .footer-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }

  .toast {
    position: fixed;
    bottom: 78px;
    left: 50%;
    transform: translateX(-50%) translateY(14px);
    background: #0f172a;
    border: 1px solid var(--c-global);
    color: #fff;
    padding: 9px 20px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 600;
    opacity: 0;
    pointer-events: none;
    transition: all 0.22s;
    z-index: 99;
  }
  .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <div class="title-row">
        <h1>应用级 VPN 智能分流器</h1>
        <span id="engineBadge" class="badge"><span class="dot"></span>后台分流守护中</span>
      </div>
      <div class="sub-info" id="topoLine">正在检测网络通道...</div>
    </div>

    <div class="top-btns">
      <button class="btn btn-preset" onclick="exportConfig()">💾 保存当前配置</button>
      <button class="btn" onclick="importConfig()">📂 导入配置</button>
      <button class="btn" onclick="testDualIP()">🔍 测试国内外IP</button>
    </div>
  </div>

  <div id="noticeBar" class="notice-bar">
    <div id="noticeText">🟢 规则已自动永久保存 | 关闭本窗口会自动退到右下角托盘继续保持分流，不断网</div>
    <label class="switch-wrap" onclick="toggleAutostart(event)">
      <div id="autoSwitch" class="switch"></div>
      <span>开机自动启动</span>
    </label>
  </div>

  <div class="main-panel">
    <div class="toolbar">
      <!-- 第一行：筛选标签 + 搜索与添加 -->
      <div class="toolbar-row">
        <div class="filter-tabs">
          <button class="tab-btn active" onclick="setTab('all', this)">全部软件 (<span id="totalCnt">0</span>)</button>
          <button class="tab-btn" onclick="setTab('running', this)">🟢 运行中 (<span id="runCnt">0</span>)</button>
          <button class="tab-btn" onclick="setTab('custom', this)">🎯 已设分流 (<span id="customCnt">0</span>)</button>
        </div>

        <div class="search-area">
          <input id="searchInput" class="search-input" type="text" placeholder="搜索软件名（如 WPS / 微信 / Chrome）" oninput="renderList()" />
          <button class="btn" onclick="pickExe()">➕ 添加桌面其他软件</button>
          <button class="btn" onclick="refreshState(true)">🔄 刷新</button>
        </div>
      </div>

      <!-- 第二行：多维一键排序方式 -->
      <div class="toolbar-row">
        <div class="sort-bar">
          <span class="sort-label">排序方式：</span>
          <button id="sortRunningBtn" class="sort-btn active" onclick="setSort('running')">🟢 运行中优先 ↑</button>
          <button id="sortModeBtn" class="sort-btn" onclick="setSort('mode')">🎯 按分流状态排序</button>
          <button id="sortAzBtn" class="sort-btn" onclick="setSort('az')">🔤 字母 A → Z</button>
        </div>
        <div style="font-size:12px;color:var(--text-dim);">
          提示：点击【按分流状态排序】可循环把「完全直连 / 仅加速国外 / 全局加速」置顶显示
        </div>
      </div>
    </div>

    <div id="appList" class="app-list"></div>
  </div>

  <div class="footer">
    <div class="footer-left">
      <div class="stats-line">
        <span>全局VPN：<strong id="stGlobal" style="color:var(--c-global)">0</strong></span>
        <span>智能国内直连：<strong id="stCn" style="color:var(--c-cn)">0</strong></span>
        <span>完全直连：<strong id="stDirect" style="color:var(--c-direct)">0</strong></span>
        <span id="lastLog" style="color:var(--text-dim)">等待分流请求...</span>
      </div>
      <div id="ipLine" class="ip-result">提示：点击右上角【🔍 测试国内外IP】可立即验证本地宽带 IP 与 VPN 国外 IP</div>
    </div>
    <div class="footer-right">
      <button id="toggleBtn" class="btn" onclick="toggleEngine()">⏸ 暂停分流</button>
      <button class="btn btn-danger" onclick="shutdownApp()">❌ 彻底退出并还原网络</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
  let stateData = null;
  let currentTab = 'all';
  let sortType = 'running';      // 'running' | 'mode' | 'az'
  let runningDesc = true;        // true = 运行中排最前
  let azAsc = true;              // true = A -> Z
  let modePriorityIdx = 0;       // 0: 完全直连优先, 1: 仅加速国外优先, 2: 全局加速优先
  let lastSig = '';

  const MODE_PRIORITY_LIST = [
    { order: { DIRECT: 0, CN_DIRECT: 1, GLOBAL: 2 }, label: '🎯 按状态：完全直连优先' },
    { order: { CN_DIRECT: 0, DIRECT: 1, GLOBAL: 2 }, label: '🎯 按状态：仅加速国外优先' },
    { order: { GLOBAL: 0, CN_DIRECT: 1, DIRECT: 2 }, label: '🎯 按状态：全局加速优先' },
  ];

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(window._tt);
    window._tt = setTimeout(() => el.classList.remove('show'), 2200);
  }

  function setTab(tab, btn) {
    currentTab = tab;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    lastSig = '';
    renderList();
  }

  function setSort(type) {
    if (type === 'running') {
      if (sortType === 'running') runningDesc = !runningDesc;
      else runningDesc = true;
      sortType = 'running';
    } else if (type === 'mode') {
      if (sortType === 'mode') modePriorityIdx = (modePriorityIdx + 1) % MODE_PRIORITY_LIST.length;
      else modePriorityIdx = 0;
      sortType = 'mode';
    } else if (type === 'az') {
      if (sortType === 'az') azAsc = !azAsc;
      else azAsc = true;
      sortType = 'az';
    }
    updateSortButtons();
    lastSig = '';
    renderList();
  }

  function updateSortButtons() {
    const bRun = document.getElementById('sortRunningBtn');
    const bMode = document.getElementById('sortModeBtn');
    const bAz = document.getElementById('sortAzBtn');

    bRun.className = 'sort-btn' + (sortType === 'running' ? ' active' : '');
    bMode.className = 'sort-btn' + (sortType === 'mode' ? ' active' : '');
    bAz.className = 'sort-btn' + (sortType === 'az' ? ' active' : '');

    bRun.textContent = sortType === 'running'
      ? (runningDesc ? '🟢 运行中优先 ↑' : '⚪ 未启动优先 ↓')
      : '🟢 运行中优先';

    bMode.textContent = sortType === 'mode'
      ? MODE_PRIORITY_LIST[modePriorityIdx].label
      : '🎯 按分流状态排序';

    bAz.textContent = sortType === 'az'
      ? (azAsc ? '🔤 字母 A → Z' : '🔤 字母 Z → A')
      : '🔤 字母 A → Z';
  }

  async function refreshState(manual = false) {
    try {
      const url = manual ? '/api/state?refresh=1' : '/api/state';
      const resp = await fetch(url);
      stateData = await resp.json();
      updateMeta();
      renderList();
      if (manual) showToast('已刷新桌面软件图标与状态');
    } catch (e) {}
  }

  function updateMeta() {
    if (!stateData) return;
    const badge = document.getElementById('engineBadge');
    const toggleBtn = document.getElementById('toggleBtn');
    if (stateData.running) {
      badge.className = 'badge';
      badge.innerHTML = '<span class="dot"></span>后台分流守护中';
      toggleBtn.textContent = '⏸ 暂停分流';
    } else {
      badge.className = 'badge paused';
      badge.innerHTML = '<span class="dot"></span>已暂停分流';
      toggleBtn.textContent = '▶ 开启分流';
    }

    document.getElementById('topoLine').textContent =
      `🚀 VPN通道：${stateData.topology.vpn_str}   |   🏠 本地宽带网卡：${stateData.topology.phys_str}`;

    const bar = document.getElementById('noticeBar');
    const txt = document.getElementById('noticeText');
    if (stateData.vpn_online) {
      bar.className = 'notice-bar';
      txt.textContent = '🟢 规则已自动永久保存 | 关闭本窗口会自动退到右下角托盘继续保持分流，不断网';
    } else {
      bar.className = 'notice-bar offline';
      txt.textContent = '🟠 检测到你的 VPN 当前未开启 — 已自动切回本地宽带直连，所有软件均可正常上网';
    }

    document.getElementById('autoSwitch').className = stateData.autostart ? 'switch on' : 'switch';

    const s = stateData.stats;
    document.getElementById('stGlobal').textContent = s.global_vpn;
    document.getElementById('stCn').textContent = s.cn_direct;
    document.getElementById('stDirect').textContent = s.direct;

    const logs = stateData.logs || [];
    if (logs.length > 0) {
      const latest = logs[logs.length - 1];
      document.getElementById('lastLog').textContent = `最新：[${latest.time}] ${latest.msg}`;
    }

    document.getElementById('totalCnt').textContent = stateData.apps.length;
    document.getElementById('runCnt').textContent = stateData.apps.filter(a => a.is_running).length;
    document.getElementById('customCnt').textContent = stateData.apps.filter(a => a.mode !== 'GLOBAL').length;
  }

  function sortApps(list) {
    const arr = [...list];
    arr.sort((a, b) => {
      if (sortType === 'running') {
        if (a.is_running !== b.is_running) {
          return runningDesc ? (a.is_running ? -1 : 1) : (a.is_running ? 1 : -1);
        }
        return a.exe.localeCompare(b.exe);
      }
      if (sortType === 'mode') {
        const order = MODE_PRIORITY_LIST[modePriorityIdx].order;
        const pa = order[a.mode] ?? 9;
        const pb = order[b.mode] ?? 9;
        if (pa !== pb) return pa - pb;
        if (a.is_running !== b.is_running) return a.is_running ? -1 : 1;
        return a.exe.localeCompare(b.exe);
      }
      // az
      return azAsc ? a.exe.localeCompare(b.exe) : b.exe.localeCompare(a.exe);
    });
    return arr;
  }

  function renderList() {
    if (!stateData) return;
    const kw = document.getElementById('searchInput').value.trim().toLowerCase();
    const listEl = document.getElementById('appList');

    let filtered = stateData.apps.filter(app => {
      if (currentTab === 'running' && !app.is_running) return false;
      if (currentTab === 'custom' && app.mode === 'GLOBAL') return false;
      if (kw) {
        return app.exe.includes(kw) || app.display.toLowerCase().includes(kw);
      }
      return true;
    });

    filtered = sortApps(filtered);

    const sig = sortType + '|' + runningDesc + '|' + azAsc + '|' + modePriorityIdx + '|' + currentTab + '|' + kw + '|' +
      filtered.map(a => a.exe + ':' + a.mode + ':' + a.is_running).join(',');
    if (sig === lastSig) return;
    lastSig = sig;

    if (filtered.length === 0) {
      listEl.innerHTML = `<div style="text-align:center;color:var(--text-dim);padding:60px 20px;font-size:14px;">
        没有找到匹配的软件，请切换筛选标签或点击右上角“➕ 添加桌面其他软件”
      </div>`;
      return;
    }

    const prevScroll = listEl.scrollTop;
    listEl.innerHTML = filtered.map(app => {
      const safeExe = app.exe.replace(/'/g, "\\'");
      return `
        <div class="app-row">
          <div class="app-left">
            <div class="app-icon-box">
              <img class="app-icon" src="${app.icon}" alt="" />
            </div>
            <div>
              <div class="app-title">${app.display}</div>
              <div class="app-sub">
                <span class="az-pill">${app.letter || '#'}</span>
                <span>${app.exe}</span>
                <span class="run-tag ${app.is_running ? '' : 'off'}">● ${app.running}</span>
              </div>
            </div>
          </div>
          <div class="seg-ctrl">
            <button class="seg-btn ${app.mode === 'GLOBAL' ? 'active-GLOBAL' : ''}" onclick="setMode('${safeExe}', 'GLOBAL', this)">🚀 全局加速</button>
            <button class="seg-btn ${app.mode === 'CN_DIRECT' ? 'active-CN_DIRECT' : ''}" onclick="setMode('${safeExe}', 'CN_DIRECT', this)">🌍 仅加速国外</button>
            <button class="seg-btn ${app.mode === 'DIRECT' ? 'active-DIRECT' : ''}" onclick="setMode('${safeExe}', 'DIRECT', this)">🏠 完全直连</button>
          </div>
        </div>
      `;
    }).join('');
    listEl.scrollTop = prevScroll;
  }

  async function setMode(exe, mode, btnEl) {
    const ctrl = btnEl.parentElement;
    ctrl.querySelectorAll('.seg-btn').forEach(b => {
      b.classList.remove('active-GLOBAL', 'active-CN_DIRECT', 'active-DIRECT');
    });
    btnEl.classList.add('active-' + mode);
    if (stateData) {
      const item = stateData.apps.find(a => a.exe === exe);
      if (item) item.mode = mode;
    }
    await fetch('/api/set_mode', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({exe, mode})
    });
    const labels = {GLOBAL: '🚀 全局加速', CN_DIRECT: '🌍 仅加速国外', DIRECT: '🏠 完全直连'};
    showToast(`已保存：${exe} → ${labels[mode]}`);
    refreshState(false);
  }

  async function exportConfig() {
    const resp = await fetch('/api/export_config', {method: 'POST'});
    const res = await resp.json();
    if (res.ok && res.path) {
      showToast(`✅ 已保存配置到：${res.path}`);
    } else if (res.error) {
      showToast(`❌ 保存失败：${res.error}`);
    }
  }

  async function importConfig() {
    const resp = await fetch('/api/import_config', {method: 'POST'});
    const res = await resp.json();
    if (res.ok) {
      lastSig = '';
      await refreshState(false);
      showToast(`✅ 已成功导入 ${res.count} 条软件分流配置`);
    } else if (res.error) {
      showToast(`❌ 导入失败：${res.error}`);
    }
  }

  async function toggleEngine() {
    await fetch('/api/toggle_engine', {method: 'POST'});
    await refreshState(false);
  }

  async function toggleAutostart(e) {
    e.preventDefault();
    const target = !(stateData && stateData.autostart);
    await fetch('/api/set_autostart', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({enabled: target})
    });
    await refreshState(false);
    showToast(target ? '✅ 已开启开机自动启动' : '已关闭开机自启');
  }

  async function pickExe() {
    const resp = await fetch('/api/pick_exe', {method: 'POST'});
    const data = await resp.json();
    if (data.exe) {
      lastSig = '';
      await refreshState(false);
      showToast(`已添加 ${data.exe}`);
    }
  }

  async function testDualIP() {
    const ipEl = document.getElementById('ipLine');
    ipEl.textContent = '🔍 正在同时测试本地宽带真实 IP 与 VPN 通道出口 IP...';
    const resp = await fetch('/api/test_ip', {method: 'POST'});
    const res = await resp.json();
    ipEl.textContent = `🏠 本地宽带直连 IP：${res.physical_ip}    |    🚀 VPN 加速通道 IP：${res.vpn_ip}`;
  }

  async function shutdownApp() {
    if (!confirm('确定要彻底退出后台分流保护并还原系统网络吗？\n（如果只是想关掉窗口让它在右下角继续工作，直接点右上角 × 即可）')) return;
    await fetch('/api/shutdown', {method: 'POST'});
    document.body.innerHTML = '<div style="display:flex;height:100vh;align-items:center;justify-content:center;color:#94a3b8;font-size:16px;">已安全停止分流并还原系统网络，可关闭此窗口。</div>';
    setTimeout(() => window.close(), 400);
  }

  updateSortButtons();
  refreshState(false);
  setInterval(() => {
    if (!document.hidden) refreshState(false);
  }, 3000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refreshState(false);
  });
</script>
</body>
</html>
"""
