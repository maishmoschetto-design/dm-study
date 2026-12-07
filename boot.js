(function () {
  "use strict";
  const KEY_STORAGE = "dm_vault_rawkey_v32";
  const SHARECODE_STORAGE = "dm_sharecode_v1";
  const DEVICE_ID_STORAGE = "dm_device_id_v1";
  const SUPABASE_URL = "https://munxwycrvaixnirmvysb.supabase.co";
  const SUPABASE_ANON = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im11bnh3eWNydmFpeG5pcm12eXNiIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTY2MTc3MjEsImV4cCI6MjExMjE5MzcyMX0.t-zWl85yk92AMohrAYOhJsE30JJJ2r4obqRN0kUK4Gc";

  const CACHE_BINS = {};
  const ASSET_URLS = {};
  const INFLIGHT = {};
  let manifestData = null;
  let activeKey = null;
  let adminSecretCache = "";

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    const CHUNK = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
    }
    return btoa(parts.join(""));
  }

  function escapeHtml(s) {
    return String(s || "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function getDeviceId() {
    try {
      let id = localStorage.getItem(DEVICE_ID_STORAGE);
      if (id && id.length >= 8) return id;
      if (crypto && typeof crypto.randomUUID === "function") {
        id = "dm_" + crypto.randomUUID();
      } else {
        const buf = new Uint8Array(16);
        crypto.getRandomValues(buf);
        id = "dm_" + Array.from(buf, b => b.toString(16).padStart(2, "0")).join("");
      }
      localStorage.setItem(DEVICE_ID_STORAGE, id);
      return id;
    } catch {
      return "dm_temp_" + Math.random().toString(36).slice(2, 12);
    }
  }

  function getDeviceLabel() {
    const ua = navigator.userAgent || "";
    let os = "Unknown";
    if (/iPad/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) os = "iPad";
    else if (/iPhone/i.test(ua)) os = "iPhone";
    else if (/Android/i.test(ua)) os = "Android";
    else if (/Windows/i.test(ua)) os = "Windows";
    else if (/Mac OS X/i.test(ua)) os = "Mac";

    let br = "Browser";
    if (/MicroMessenger/i.test(ua)) br = "WeChat";
    else if (/Edg/i.test(ua)) br = "Edge";
    else if (/Chrome/i.test(ua)) br = "Chrome";
    else if (/Safari/i.test(ua)) br = "Safari";
    return `${os} ${br}`;
  }

  async function callSupabaseRpc(fnName, payload) {
    const resp = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fnName}`, {
      method: "POST",
      headers: {
        "apikey": SUPABASE_ANON,
        "Authorization": `Bearer ${SUPABASE_ANON}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload || {})
    });
    if (!resp.ok) {
      throw new Error(`RPC ${fnName} failed HTTP ${resp.status}`);
    }
    return await resp.json();
  }

  async function deriveAesKeyFromPassword(password, saltBytes, iter) {
    const enc = new TextEncoder().encode(password);
    const baseKey = await crypto.subtle.importKey("raw", enc, "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: iter, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      true,
      ["decrypt"]
    );
  }

  async function importRawAesKey(rawB64, extractable) {
    return crypto.subtle.importKey(
      "raw",
      b64ToBytes(rawB64),
      { name: "AES-GCM" },
      Boolean(extractable),
      ["decrypt"]
    );
  }

  async function fetchWithRetry(url, retries) {
    let lastErr;
    for (let i = 0; i <= retries; i++) {
      try {
        const resp = await fetch(url);
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return await resp.arrayBuffer();
      } catch (err) {
        lastErr = err;
        if (i < retries) await new Promise(r => setTimeout(r, 450 * (i + 1)));
      }
    }
    throw lastErr;
  }

  async function decryptBinary(url, key) {
    const raw = await fetchWithRetry(url, 3);
    const buf = new Uint8Array(raw);
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    return await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  }

  async function gunzipBuffer(buf) {
    if (typeof DecompressionStream === "function") {
      const ds = new DecompressionStream("gzip");
      const stream = new Blob([buf]).stream().pipeThrough(ds);
      return await new Response(stream).arrayBuffer();
    }
    return buf;
  }

  function unpackArchive(buf, mime, useDataUrl) {
    const view = new DataView(buf);
    const u8 = new Uint8Array(buf);
    const dec = new TextDecoder("utf-8");
    let offset = 0;
    const count = view.getUint32(offset, true);
    offset += 4;
    for (let i = 0; i < count; i++) {
      const nameLen = view.getUint16(offset, true);
      offset += 2;
      const name = dec.decode(u8.subarray(offset, offset + nameLen));
      offset += nameLen;
      const dataLen = view.getUint32(offset, true);
      offset += 4;
      const slice = u8.slice(offset, offset + dataLen);
      offset += dataLen;
      if (useDataUrl) {
        ASSET_URLS[name] = "data:" + mime + ";base64," + bytesToB64(slice);
      } else {
        ASSET_URLS[name] = URL.createObjectURL(new Blob([slice], { type: mime }));
      }
    }
  }

  async function ensureAsset(relPath) {
    if (ASSET_URLS[relPath]) return ASSET_URLS[relPath];
    if (INFLIGHT[relPath]) return INFLIGHT[relPath];
    const meta = manifestData && manifestData.assets && manifestData.assets[relPath];
    if (!meta || !activeKey) return "";

    const task = (async () => {
      if (meta.file) {
        const plain = await decryptBinary(meta.file, activeKey);
        const url = URL.createObjectURL(new Blob([plain], { type: meta.mime }));
        ASSET_URLS[relPath] = url;
        return url;
      }
      if (meta.pack) {
        const isImg = meta.mime.indexOf("image/") === 0;
        if (!CACHE_BINS[meta.pack]) {
          CACHE_BINS[meta.pack] = decryptBinary(meta.pack, activeKey)
            .then(buf => unpackArchive(buf, meta.mime, isImg))
            .catch(err => {
              delete CACHE_BINS[meta.pack];
              throw err;
            });
        }
        await CACHE_BINS[meta.pack];
        return ASSET_URLS[relPath] || "";
      }
      return "";
    })();

    INFLIGHT[relPath] = task;
    try {
      return await task;
    } finally {
      delete INFLIGHT[relPath];
    }
  }

  async function launchWithKey(key, authMeta) {
    activeKey = key;
    const man = manifestData;
    const [plainBuf, heroesBuf] = await Promise.all([
      decryptBinary(man.appBundle || "enc/app_bundle.enc?v32", key),
      decryptBinary(man.heroesPack || "enc/heroes.enc?v32", key)
    ]);
    const bundleBytes = man.compressed === "gzip" ? await gunzipBuffer(plainBuf) : plainBuf;
    unpackArchive(heroesBuf, "image/jpeg", true);
    CACHE_BINS[man.heroesPack || "enc/heroes.enc?v32"] = Promise.resolve();

    const payload = JSON.parse(new TextDecoder("utf-8").decode(bundleBytes));

    window.__DM_IS_ENCRYPTED_STATIC = true;
    window.__DM_GET_CACHED_URL = (rel) => ASSET_URLS[rel] || "";
    window.__DM_ENSURE_ASSET = ensureAsset;
    window.__DM_LOCK_VAULT = () => {
      try {
        localStorage.removeItem(KEY_STORAGE);
        localStorage.removeItem("dm_vault_rawkey_v1");
        localStorage.removeItem(SHARECODE_STORAGE);
      } catch {}
      const cleanUrl = window.location.pathname + window.location.hash;
      window.location.replace(cleanUrl);
    };

    const lockEl = document.getElementById("vaultLockScreen");
    if (lockEl) lockEl.remove();

    const root = document.getElementById("appRoot");
    root.innerHTML = payload.shellHtml;

    root.querySelectorAll("img[data-enc-src]").forEach(img => {
      const rel = img.getAttribute("data-enc-src");
      if (rel && ASSET_URLS[rel]) img.src = ASSET_URLS[rel];
    });

    for (const sc of payload.scripts) {
      (0, eval)(sc.code);
    }

    // Post-mount enhancements: Admin button for family mode OR device quota pill for sharecode mode
    const navActions = document.querySelector(".nav-actions");
    if (navActions) {
      if (authMeta && authMeta.mode === "family") {
        const admBtn = document.createElement("button");
        admBtn.className = "pill-btn";
        admBtn.id = "openAdminModalBtn";
        admBtn.textContent = "🔑 分享码管理";
        admBtn.addEventListener("click", () => openAdminModal());
        navActions.insertBefore(admBtn, navActions.firstChild);
      } else if (authMeta && authMeta.mode === "sharecode") {
        const badge = document.createElement("span");
        badge.className = "dm-share-status";
        badge.textContent = `🎫 激活码 ${authMeta.code} (${authMeta.used}/${authMeta.max}台)`;
        navActions.insertBefore(badge, navActions.firstChild);
      }
    }
  }

  function buildShareUrl(code) {
    const base = window.location.origin + window.location.pathname;
    return `${base}?sharecode=${encodeURIComponent(code)}`;
  }

  async function renderAdminCodesList() {
    const listEl = document.getElementById("dmCodesList");
    if (!listEl || !adminSecretCache) return;
    listEl.innerHTML = '<div style="font-size:13px;color:var(--muted);padding:10px 0;">⏳ 正在加载激活码列表...</div>';
    try {
      const res = await callSupabaseRpc("admin_list_codes", { p_admin_secret: adminSecretCache });
      if (!res.ok) {
        listEl.innerHTML = '<div class="vault-error">管理员验证已失效，请重新输入密码。</div>';
        return;
      }
      const codes = res.codes || [];
      if (!codes.length) {
        listEl.innerHTML = '<div style="font-size:13px;color:var(--muted);padding:12px;text-align:center;">暂无激活码，点击上方按钮即可生成第 1 个 3 设备分享链接。</div>';
        return;
      }
      listEl.innerHTML = codes.map(c => {
        const url = buildShareUrl(c.code);
        const devsHtml = (c.devices || []).length
          ? `<div class="dm-dev-list">${c.devices.map((d, idx) =>
              `<div>#${idx + 1} ${escapeHtml(d.device_label || d.device_id.slice(0, 12))} · ${new Date(d.last_seen_at).toLocaleString()} (${d.use_count}次)</div>`
            ).join("")}</div>`
          : '<div class="dm-dev-list">尚无设备激活（0/' + c.max_devices + ' 台）</div>';
        return `
          <div class="dm-code-card">
            <div class="dm-code-top">
              <div>
                <span class="dm-code-pill">${escapeHtml(c.code)}</span>
                <span style="margin-left:8px;font-size:13px;font-weight:700;">${escapeHtml(c.note || "未填备注")}</span>
              </div>
              <div style="font-size:12.5px;font-weight:700;color:${c.is_active ? "#047857" : "#b91c1c"};">
                ${c.is_active ? "✅ 启用中" : "🚫 已停用"} · ${c.used_devices}/${c.max_devices} 台
              </div>
            </div>
            <div style="margin-top:6px;font-size:12px;color:var(--muted);word-break:break-all;">${escapeHtml(url)}</div>
            ${devsHtml}
            <div class="dm-code-actions">
              <button class="pill-btn primary" style="min-height:30px;padding:3px 10px;font-size:12px;" data-adm-copy="${escapeHtml(url)}">📋 复制分享链接</button>
              <button class="pill-btn" style="min-height:30px;padding:3px 10px;font-size:12px;" data-adm-act="reset_devices" data-adm-code="${escapeHtml(c.code)}">🔄 清空设备名额</button>
              <button class="pill-btn" style="min-height:30px;padding:3px 10px;font-size:12px;" data-adm-act="${c.is_active ? "disable" : "enable"}" data-adm-code="${escapeHtml(c.code)}">${c.is_active ? "🚫 停用" : "✅ 启用"}</button>
              <button class="pill-btn" style="min-height:30px;padding:3px 10px;font-size:12px;color:#b91c1c;" data-adm-act="delete" data-adm-code="${escapeHtml(c.code)}">🗑️ 删除</button>
            </div>
          </div>
        `;
      }).join("");

      listEl.querySelectorAll("[data-adm-copy]").forEach(btn => {
        btn.addEventListener("click", async () => {
          const url = btn.getAttribute("data-adm-copy");
          try {
            await navigator.clipboard.writeText(url);
            btn.textContent = "✅ 已复制链接";
            setTimeout(() => { btn.textContent = "📋 复制分享链接"; }, 1800);
          } catch {
            prompt("请手动复制下方链接发给亲友：", url);
          }
        });
      });

      listEl.querySelectorAll("[data-adm-act]").forEach(btn => {
        btn.addEventListener("click", async () => {
          const action = btn.getAttribute("data-adm-act");
          const code = btn.getAttribute("data-adm-code");
          if (action === "delete" && !confirm(`确定删除激活码 ${code}？已激活设备将无法再使用。`)) return;
          btn.disabled = true;
          await callSupabaseRpc("admin_manage_code", { p_admin_secret: adminSecretCache, p_action: action, p_code: code });
          await renderAdminCodesList();
        });
      });
    } catch (err) {
      listEl.innerHTML = `<div class="vault-error">加载失败：${escapeHtml(err.message)}</div>`;
    }
  }

  function setupAdminModal() {
    const backdrop = document.getElementById("dmAdminBackdrop");
    const loginBox = document.getElementById("dmAdminLoginBox");
    const panelBody = document.getElementById("dmAdminPanelBody");
    const secretInput = document.getElementById("dmAdminSecretInput");
    const loginErr = document.getElementById("dmAdminLoginErr");

    document.getElementById("dmAdminCloseBtn").addEventListener("click", () => backdrop.classList.add("hidden"));
    document.getElementById("openAdminFromLockBtn").addEventListener("click", () => openAdminModal());

    document.getElementById("dmAdminLoginBtn").addEventListener("click", async () => {
      const pw = (secretInput.value || "").trim();
      if (!pw) return;
      loginErr.classList.add("hidden");
      const res = await callSupabaseRpc("admin_list_codes", { p_admin_secret: pw }).catch(() => ({ ok: false }));
      if (res && res.ok) {
        adminSecretCache = pw;
        loginBox.classList.add("hidden");
        panelBody.classList.remove("hidden");
        await renderAdminCodesList();
      } else {
        loginErr.textContent = "管理员密码错误。";
        loginErr.classList.remove("hidden");
      }
    });

    document.getElementById("dmCreateCodeBtn").addEventListener("click", async () => {
      const note = document.getElementById("dmNewNote").value.trim();
      const maxDev = parseInt(document.getElementById("dmNewMax").value || "3", 10) || 3;
      const customCode = document.getElementById("dmNewCode").value.trim();
      const statusEl = document.getElementById("dmCreateStatus");
      statusEl.textContent = "正在生成...";
      try {
        const res = await callSupabaseRpc("admin_create_code", {
          p_admin_secret: adminSecretCache,
          p_code: customCode,
          p_max_devices: maxDev,
          p_note: note
        });
        if (res.ok) {
          const url = buildShareUrl(res.code);
          document.getElementById("dmNewCode").value = "";
          document.getElementById("dmNewNote").value = "";
          try { await navigator.clipboard.writeText(url); } catch {}
          statusEl.textContent = `✅ 已生成 ${res.code}（已复制链接）`;
          await renderAdminCodesList();
        } else {
          statusEl.textContent = "❌ 生成失败：" + (res.error || "");
        }
      } catch (e) {
        statusEl.textContent = "❌ 请求错误：" + e.message;
      }
    });

    document.getElementById("dmRefreshCodesBtn").addEventListener("click", () => renderAdminCodesList());
  }

  async function openAdminModal() {
    const backdrop = document.getElementById("dmAdminBackdrop");
    const loginBox = document.getElementById("dmAdminLoginBox");
    const panelBody = document.getElementById("dmAdminPanelBody");
    backdrop.classList.remove("hidden");
    if (adminSecretCache) {
      loginBox.classList.add("hidden");
      panelBody.classList.remove("hidden");
      await renderAdminCodesList();
    } else {
      loginBox.classList.remove("hidden");
      panelBody.classList.add("hidden");
    }
  }

  async function tryActivateSharecode(code, remember) {
    const res = await callSupabaseRpc("activate_sharecode", {
      p_code: code,
      p_device_id: getDeviceId(),
      p_device_label: getDeviceLabel()
    });
    if (!res || !res.ok || !res.raw_key) {
      throw new Error((res && res.message) || "激活码无效或设备数量已满。");
    }
    try {
      localStorage.removeItem(KEY_STORAGE);
      localStorage.removeItem("dm_vault_rawkey_v1");
      if (remember) localStorage.setItem(SHARECODE_STORAGE, res.code);
    } catch {}
    const key = await importRawAesKey(res.raw_key, false);
    await launchWithKey(key, {
      mode: "sharecode",
      code: res.code,
      used: res.used_devices,
      max: res.max_devices
    });
  }

  async function bootstrap() {
    setupAdminModal();
    const manifestPromise = fetch("enc/manifest.json?v36").then(r => r.json()).then(m => { manifestData = m; return m; });

    const form = document.getElementById("vaultUnlockForm");
    const input = document.getElementById("vaultPassInput");
    const errEl = document.getElementById("vaultErrorMsg");
    const btn = document.getElementById("vaultUnlockBtn");
    const rememberChk = document.getElementById("vaultRememberChk");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = (input.value || "").trim();
      if (!pw) return;
      errEl.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "⏳ 正在校验并解密全 32 册绘本...";
      try {
        const man = manifestData || await manifestPromise;
        // 1. Try local family password derivation first
        let familyOk = false;
        try {
          const key = await deriveAesKeyFromPassword(pw, b64ToBytes(man.salt), man.iter);
          await launchWithKey(key, { mode: "family" });
          adminSecretCache = pw;
          familyOk = true;
          if (rememberChk.checked) {
            const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
            try { localStorage.setItem(KEY_STORAGE, bytesToB64(raw)); } catch {}
          }
          // Re-inject admin button since adminSecretCache was just set
          const navActions = document.querySelector(".nav-actions");
          if (navActions && !document.getElementById("openAdminModalBtn")) {
            const admBtn = document.createElement("button");
            admBtn.className = "pill-btn";
            admBtn.id = "openAdminModalBtn";
            admBtn.textContent = "🔑 分享码管理";
            admBtn.addEventListener("click", () => openAdminModal());
            navActions.insertBefore(admBtn, navActions.firstChild);
          }
        } catch {
          familyOk = false;
        }
        if (familyOk) return;

        // 2. Otherwise verify as 3-device Sharecode via Supabase RPC
        btn.textContent = "⏳ 正在验证激活码并绑定设备 (限3台)...";
        await tryActivateSharecode(pw, rememberChk.checked);
      } catch (err) {
        errEl.textContent = err && err.message && /[\u4e00-\u9fa5]/.test(err.message)
          ? err.message
          : "访问密码或激活码不正确，请检查后再试。";
        errEl.classList.remove("hidden");
        btn.disabled = false;
        btn.textContent = "🔓 解锁进入精读馆";
        input.select();
      }
    });

    await manifestPromise;

    // Auto-activate ?sharecode=XXXX or ?code=XXXX link if present
    const params = new URLSearchParams(window.location.search);
    const urlShare = (params.get("sharecode") || params.get("code") || "").trim();
    if (urlShare) {
      input.value = urlShare;
      btn.disabled = true;
      btn.textContent = "⏳ 正在检验分享激活码与设备上限...";
      try {
        await tryActivateSharecode(urlShare, rememberChk.checked);
        return;
      } catch (err) {
        try { localStorage.removeItem(SHARECODE_STORAGE); } catch {}
        errEl.textContent = (err && err.message) || "激活码无效或已达设备上限。";
        errEl.classList.remove("hidden");
        btn.disabled = false;
        btn.textContent = "🔓 解锁进入精读馆";
        return;
      }
    }

    // Returning family device (cached raw key)
    try {
      const saved = localStorage.getItem(KEY_STORAGE) || localStorage.getItem("dm_vault_rawkey_v1");
      if (saved) {
        const raw = b64ToBytes(saved);
        const imported = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, true, ["decrypt"]);
        await launchWithKey(imported, { mode: "family" });
        try { localStorage.setItem(KEY_STORAGE, saved); } catch {}
        return;
      }
    } catch {
      try { localStorage.removeItem(KEY_STORAGE); } catch {}
    }

    // Returning friend device (re-verify saved sharecode online so revocations take effect!)
    try {
      const savedShare = localStorage.getItem(SHARECODE_STORAGE);
      if (savedShare) {
        btn.disabled = true;
        btn.textContent = "⏳ 正在核验已绑定设备授权...";
        await tryActivateSharecode(savedShare, true);
        return;
      }
    } catch (err) {
      try { localStorage.removeItem(SHARECODE_STORAGE); } catch {}
      errEl.textContent = (err && err.message) || "该激活码授权已失效，请重新输入。";
      errEl.classList.remove("hidden");
      btn.disabled = false;
      btn.textContent = "🔓 解锁进入精读馆";
    }
  }

  bootstrap().catch(err => {
    const errEl = document.getElementById("vaultErrorMsg");
    if (errEl) {
      errEl.textContent = "网络波动导致加载失败，请刷新重试。";
      errEl.classList.remove("hidden");
    }
    console.error(err);
  });
})();
