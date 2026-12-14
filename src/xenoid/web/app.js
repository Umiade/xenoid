/* Xenoid Workbench — Self-contained WebCodecs H.264/Opus + Standard MCP SPA.
 * Zero external assets, zero inline styles, zero persistent token storage.
 */
(function () {
  "use strict";

  const XNDS_HEADER_SIZE = 20;
  const XNDS_MAGIC = 0x584e4453; // "XNDS"
  const XNDS_MAX_PAYLOAD = 4 * 1024 * 1024;
  const XNDS_FRAME = Object.freeze({
    AVC_CONFIG: 1,
    AVC_KEYFRAME: 2,
    AVC_DELTA: 3,
    OPUS_AUDIO: 4,
    DISPLAY_INFO: 5,
    HEARTBEAT: 6,
  });
  const WS_PROTOCOL_VERSION = "xenoid.v1";
  const WS_TOKEN_PREFIX = "xenoid.token.";
  const MCP_PROTOCOL_VERSION = "2025-06-18";
  const SESSION_TOKEN_KEY = "xenoid_workbench_token";
  const WALL_FALLBACK_MIN_DISPATCH_MS = 300;
  const WALL_FALLBACK_MAX_INFLIGHT = 2;
  const WS_HANDSHAKE_CONCURRENCY = 4;

  function computeWallDispatchMs(rpm) {
    const budget = Number(rpm) > 0 ? Number(rpm) : 600;
    const share = Math.max(1, budget * 0.35);
    return Math.max(WALL_FALLBACK_MIN_DISPATCH_MS, Math.ceil(60000 / share));
  }

  function computeWorkbenchFallbackMs(rpm) {
    const budget = Number(rpm) > 0 ? Number(rpm) : 600;
    const share = Math.max(1, budget * 0.45);
    return Math.max(600, Math.ceil(60000 / share));
  }

  class WallFallbackScheduler {
    constructor(opts) {
      const cfg = opts || {};
      this.baseDispatchMs = Math.max(50, Number(cfg.minDispatchMs) || WALL_FALLBACK_MIN_DISPATCH_MS);
      this.tileIntervalMs = Math.max(200, Number(cfg.tileIntervalMs) || 2000);
      this.maxInFlight = Math.max(1, Number(cfg.maxInFlight) || WALL_FALLBACK_MAX_INFLIGHT);
      this._nowFn = typeof cfg.nowFn === "function" ? cfg.nowFn : () => Date.now();
      this._isHiddenFn =
        typeof cfg.isHiddenFn === "function"
          ? cfg.isHiddenFn
          : () => typeof document !== "undefined" && Boolean(document.hidden);
      this._effectiveDispatchMs = this.baseDispatchMs;
      this._pausedUntil = 0;
      this._lastDispatchAt = 0;
      this._inFlight = 0;
      this._entries = new Map();
      this._order = [];
      this._cursor = 0;
      this._timer = null;
    }

    configureBudget(rpm) {
      this.baseDispatchMs = computeWallDispatchMs(rpm);
      this._effectiveDispatchMs = this.baseDispatchMs;
    }

    register(key, fn) {
      if (!this._entries.has(key)) {
        this._order.push(key);
      }
      this._entries.set(key, { fn, lastRunAt: 0, running: false });
      this._schedule();
    }

    unregister(key) {
      if (!this._entries.delete(key)) return;
      const idx = this._order.indexOf(key);
      if (idx >= 0) {
        this._order.splice(idx, 1);
        if (this._cursor >= this._order.length) this._cursor = 0;
      }
      if (this._entries.size === 0) this._stopTimer();
    }

    clear() {
      this._entries.clear();
      this._order = [];
      this._cursor = 0;
      this._stopTimer();
    }

    _stopTimer() {
      if (this._timer !== null) {
        clearTimeout(this._timer);
        this._timer = null;
      }
    }

    _onRateLimited(retryAfterSeconds) {
      const waitMs = Math.max(1000, Math.ceil((Number(retryAfterSeconds) || 1) * 1000));
      this._pausedUntil = Math.max(this._pausedUntil, this._nowFn() + waitMs);
      this._effectiveDispatchMs = Math.min(30000, this._effectiveDispatchMs * 2);
    }

    _schedule() {
      if (this._timer !== null || this._entries.size === 0) return;
      const now = this._nowFn();
      const nextPause = Math.max(0, this._pausedUntil - now);
      const nextGap = this._lastDispatchAt ? Math.max(0, this._lastDispatchAt + this._effectiveDispatchMs - now) : 0;
      const delay = Math.max(nextPause, nextGap, 0);
      this._timer = setTimeout(() => {
        this._timer = null;
        this._tick();
      }, delay);
    }

    _tick() {
      if (this._entries.size === 0) return;
      if (this._isHiddenFn()) {
        this._timer = setTimeout(() => {
          this._timer = null;
          this._tick();
        }, 500);
        return;
      }
      const now = this._nowFn();
      if (now < this._pausedUntil || this._inFlight >= this.maxInFlight) {
        this._schedule();
        return;
      }
      if (this._lastDispatchAt && now - this._lastDispatchAt < this._effectiveDispatchMs) {
        this._schedule();
        return;
      }
      const count = this._order.length;
      let chosenKey = null;
      for (let step = 0; step < count; step += 1) {
        const idx = (this._cursor + step) % count;
        const candidateKey = this._order[idx];
        const entry = this._entries.get(candidateKey);
        if (!entry || entry.running) continue;
        if (entry.lastRunAt && now - entry.lastRunAt < this.tileIntervalMs) continue;
        chosenKey = candidateKey;
        this._cursor = (idx + 1) % count;
        break;
      }
      if (chosenKey === null) {
        this._timer = setTimeout(() => {
          this._timer = null;
          this._tick();
        }, Math.min(250, this._effectiveDispatchMs));
        return;
      }
      const entry = this._entries.get(chosenKey);
      entry.running = true;
      entry.lastRunAt = now;
      this._lastDispatchAt = now;
      this._inFlight += 1;
      Promise.resolve()
        .then(() => entry.fn())
        .catch((err) => {
          if (err && err.status === 429) {
            this._onRateLimited(err.retryAfterSeconds || 1);
          }
        })
        .finally(() => {
          entry.running = false;
          this._inFlight = Math.max(0, this._inFlight - 1);
          this._schedule();
        });
      this._schedule();
    }
  }

  function parseXndsHeader(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength < XNDS_HEADER_SIZE) {
      throw new Error("xnds_truncated_header");
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magic = view.getUint32(0, false);
    if (magic !== XNDS_MAGIC) {
      throw new Error("xnds_bad_magic");
    }
    const frameType = view.getUint8(4);
    const flags = view.getUint8(5);
    const reserved = view.getUint16(6, false);
    const ptsHi = view.getUint32(8, false);
    const ptsLo = view.getUint32(12, false);
    const ptsUs = ptsHi * 4294967296 + ptsLo;
    const payloadLen = view.getUint32(16, false);
    if (payloadLen > XNDS_MAX_PAYLOAD) {
      throw new Error("xnds_payload_too_large");
    }
    return { frameType, flags, reserved, ptsUs, payloadLen };
  }

  class XndsFrameAccumulator {
    constructor() {
      this._buf = new Uint8Array(0);
    }

    push(chunk) {
      const incoming = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      if (incoming.byteLength === 0) return [];
      const merged = new Uint8Array(this._buf.byteLength + incoming.byteLength);
      merged.set(this._buf, 0);
      merged.set(incoming, this._buf.byteLength);
      this._buf = merged;
      const frames = [];
      let offset = 0;
      while (this._buf.byteLength - offset >= XNDS_HEADER_SIZE) {
        const slice = this._buf.subarray(offset);
        const hdr = parseXndsHeader(slice);
        const total = XNDS_HEADER_SIZE + hdr.payloadLen;
        if (this._buf.byteLength - offset < total) break;
        const payload = this._buf.slice(offset + XNDS_HEADER_SIZE, offset + total);
        frames.push({ ...hdr, payload });
        offset += total;
      }
      if (offset > 0) {
        this._buf = this._buf.slice(offset);
      }
      return frames;
    }

    reset() {
      this._buf = new Uint8Array(0);
    }
  }

  function parseDisplayInfoPayload(payload) {
    if (!(payload instanceof Uint8Array) || payload.byteLength < 12) {
      throw new Error("display_info_invalid");
    }
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    return {
      width: view.getUint32(0, false),
      height: view.getUint32(4, false),
      rotation: view.getUint32(8, false),
    };
  }

  function findAnnexBNalUnits(bytes) {
    const units = [];
    let i = 0;
    const len = bytes.byteLength;
    while (i + 3 < len) {
      let startLen = 0;
      if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 1) {
        startLen = 3;
      } else if (i + 3 < len && bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 0 && bytes[i + 3] === 1) {
        startLen = 4;
      }
      if (startLen > 0) {
        const nalStart = i + startLen;
        let next = nalStart;
        while (next + 2 < len) {
          if (
            bytes[next] === 0 &&
            bytes[next + 1] === 0 &&
            (bytes[next + 2] === 1 || (next + 3 < len && bytes[next + 2] === 0 && bytes[next + 3] === 1))
          ) {
            break;
          }
          next += 1;
        }
        units.push(bytes.subarray(nalStart, next + 2 < len ? next : len));
        i = next;
      } else {
        i += 1;
      }
    }
    return units;
  }

  function extractAvcCodecFromAnnexB(bytes) {
    const units = findAnnexBNalUnits(bytes);
    for (const nal of units) {
      if (nal.byteLength >= 4 && (nal[0] & 0x1f) === 7) {
        const hex = (n) => n.toString(16).padStart(2, "0");
        return "avc1." + hex(nal[1]) + hex(nal[2]) + hex(nal[3]);
      }
    }
    return "avc1.64002a";
  }

  function bytesStartsWith(haystack, prefix) {
    if (prefix.byteLength === 0 || haystack.byteLength < prefix.byteLength) return false;
    for (let i = 0; i < prefix.byteLength; i += 1) {
      if (haystack[i] !== prefix[i]) return false;
    }
    return true;
  }

  function concatAnnexBConfigAndFrame(config, frame) {
    if (!config || config.byteLength === 0) return frame;
    if (bytesStartsWith(frame, config)) return frame;
    const out = new Uint8Array(config.byteLength + frame.byteLength);
    out.set(config, 0);
    out.set(frame, config.byteLength);
    return out;
  }

  function normalizePointerCoords(x, y, width, height) {
    const w = Math.max(1, width);
    const h = Math.max(1, height);
    return {
      xNorm: Math.min(1, Math.max(0, x / w)),
      yNorm: Math.min(1, Math.max(0, y / h)),
    };
  }

  function denormalizePointerCoords(xNorm, yNorm, width, height) {
    return {
      x: Math.round(Math.min(1, Math.max(0, xNorm)) * width),
      y: Math.round(Math.min(1, Math.max(0, yNorm)) * height),
    };
  }

  function computeContainedRect(boxWidth, boxHeight, contentWidth, contentHeight) {
    const bw = Math.max(1, Number(boxWidth) || 1);
    const bh = Math.max(1, Number(boxHeight) || 1);
    const cw = Math.max(1, Number(contentWidth) || 1);
    const ch = Math.max(1, Number(contentHeight) || 1);
    const boxRatio = bw / bh;
    const contentRatio = cw / ch;
    if (contentRatio > boxRatio) {
      const renderW = bw;
      const renderH = bw / contentRatio;
      return { left: 0, top: (bh - renderH) / 2, width: renderW, height: renderH };
    }
    const renderH = bh;
    const renderW = bh * contentRatio;
    return { left: (bw - renderW) / 2, top: 0, width: renderW, height: renderH };
  }

  function mapClientPointToDevice(clientX, clientY, boxRect, displayWidth, displayHeight) {
    const dw = Math.max(1, Number(displayWidth) || 1080);
    const dh = Math.max(1, Number(displayHeight) || 2340);
    const rect = boxRect || { left: 0, top: 0, width: 1, height: 1 };
    const contained = computeContainedRect(rect.width, rect.height, dw, dh);
    const localX = clientX - rect.left - contained.left;
    const localY = clientY - rect.top - contained.top;
    const norm = normalizePointerCoords(localX, localY, contained.width, contained.height);
    const x = Math.min(dw - 1, Math.max(0, Math.round(norm.xNorm * (dw - 1))));
    const y = Math.min(dh - 1, Math.max(0, Math.round(norm.yNorm * (dh - 1))));
    return { x, y, xNorm: norm.xNorm, yNorm: norm.yNorm };
  }

  function parseBounds(bounds) {
    if (Array.isArray(bounds) && bounds.length === 4) {
      return bounds.map(Number);
    }
    if (typeof bounds === "string") {
      const m = bounds.match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/);
      if (m) return [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    }
    return null;
  }

  function hitTestUiNode(node, x, y) {
    if (!node || typeof node !== "object") return null;
    const b = parseBounds(node.bounds);
    const inside = b ? x >= b[0] && x <= b[2] && y >= b[1] && y <= b[3] : true;
    if (!inside) return null;
    const children = Array.isArray(node.children) ? node.children : [];
    for (let i = children.length - 1; i >= 0; i -= 1) {
      const childHit = hitTestUiNode(children[i], x, y);
      if (childHit) return childHit;
    }
    return b ? node : null;
  }

  function buildUiSelector(node) {
    if (!node || typeof node !== "object") return {};
    if (node.id) return { id: String(node.id) };
    if (node.text) return { text: String(node.text) };
    if (node.desc || node.contentDesc) return { desc: String(node.desc || node.contentDesc) };
    if (node.class || node.className) return { className: String(node.class || node.className) };
    return {};
  }

  function generateAutomationScript(steps) {
    const lines = ["export default async function task(xenoid, ui, device) {"];
    for (const step of steps || []) {
      if (!step || typeof step !== "object") continue;
      if (step.type === "ui.tap") {
        lines.push("  await ui.tap(" + JSON.stringify(step.selector || {}) + ");");
      } else if (step.type === "text") {
        lines.push("  await device.text(" + JSON.stringify(String(step.text || "")) + ");");
      } else if (step.type === "key") {
        lines.push("  await device.key(" + JSON.stringify(String(step.name || "KEY_ENTER")) + ");");
      } else if (step.type === "sleep") {
        lines.push("  await device.sleep(" + Math.max(0, Number(step.ms) || 0) + ");");
      }
    }
    lines.push("}");
    return lines.join("\n") + "\n";
  }

  function inferScopesFromTools(toolList, meta) {
    const scopes = new Set();
    if (meta && Array.isArray(meta.scopes)) {
      for (const s of meta.scopes) {
        if (typeof s === "string" && s) scopes.add(s);
      }
    }
    for (const t of toolList || []) {
      const name = t && t.name ? String(t.name) : "";
      const ops =
        t &&
        t.inputSchema &&
        t.inputSchema.properties &&
        t.inputSchema.properties.op &&
        Array.isArray(t.inputSchema.properties.op.enum)
          ? t.inputSchema.properties.op.enum
          : [];
      if (name) scopes.add("read");
      if (name === "xenoid_up" || name === "xenoid_stop" || name === "xenoid_input") {
        scopes.add("control");
      }
      if (
        (name === "xenoid_frida" && ops.includes("start")) ||
        (name === "xenoid_inspect" && ops.includes("cleanup")) ||
        (name === "xenoid_capture" && ops.includes("start"))
      ) {
        scopes.add("inspect");
      }
      if (name === "xenoid_instances" && (ops.includes("create") || ops.includes("delete"))) {
        scopes.add("admin");
      }
      if (name === "xenoid_root_exec") {
        scopes.add("root");
      }
    }
    if (scopes.has("admin")) scopes.add("control");
    if (scopes.size > 0) scopes.add("read");
    return Array.from(scopes).sort();
  }

  const XenoidConsole = {
    MCP_PROTOCOL_VERSION,
    XNDS_HEADER_SIZE,
    XNDS_MAGIC,
    XNDS_FRAME,
    WALL_FALLBACK_MIN_DISPATCH_MS,
    WALL_FALLBACK_MAX_INFLIGHT,
    WS_HANDSHAKE_CONCURRENCY,
    computeWallDispatchMs,
    computeWorkbenchFallbackMs,
    WallFallbackScheduler,
    parseXndsHeader,
    XndsFrameAccumulator,
    parseDisplayInfoPayload,
    extractAvcCodecFromAnnexB,
    concatAnnexBConfigAndFrame,
    normalizePointerCoords,
    denormalizePointerCoords,
    computeContainedRect,
    mapClientPointToDevice,
    hitTestUiNode,
    buildUiSelector,
    generateAutomationScript,
    inferScopesFromTools,
  };
  globalThis.XenoidConsole = XenoidConsole;

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  // ---------------------------------------------------------------------------
  // Browser Runtime: Standard MCP Client + Slim /v1/ Routes + Workbench UI
  // ---------------------------------------------------------------------------
  const state = {
    token: "",
    scopes: new Set(),
    instances: [],
    telemetry: new Map(),
    selected: new Set(),
    page: 1,
    density: 9,
    search: "",
    activeInstance: null,
    activeTab: "apps",
    activeSession: null,
    tileSessions: new Map(),
    tileElements: new Map(),
    wsQueue: [],
    wsInFlight: 0,
    wallScheduler: new WallFallbackScheduler(),
    workbenchFallbackMs: 1200,
    lastUiTree: null,
    logcatTimer: null,
    fleetTimer: null,
    rpcSeq: 1,
    activeJobId: null,
    captureState: "idle",
    confirmResolve: null,
    audioEnabled: false,
    fleetLoadedOnce: false,
    workbenchBusy: false,
  };

  const $ = (id) => document.getElementById(id);
  const nowMs = () => (typeof performance !== "undefined" && performance.now ? performance.now() : Date.now());

  function clearChildren(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
    el.textContent = "";
  }

  function renderLoading(container, label) {
    if (!container) return;
    clearChildren(container);
    const wrap = document.createElement("div");
    wrap.className = "loading-inline";
    const spin = document.createElement("span");
    spin.className = "spinner";
    spin.setAttribute("aria-hidden", "true");
    const txt = document.createElement("span");
    txt.textContent = String(label || "Loading...");
    wrap.appendChild(spin);
    wrap.appendChild(txt);
    container.appendChild(wrap);
  }

  function toast(message, kind) {
    const container = $("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = "toast " + (kind ? "toast-" + kind : "");
    el.textContent = String(message);
    container.appendChild(el);
    setTimeout(() => {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 3600);
  }

  function hasScope(scope) {
    return state.scopes.has(scope);
  }

  function applyScopeVisibility() {
    document.querySelectorAll("[data-require-scope]").forEach((el) => {
      const needed = el.getAttribute("data-require-scope");
      el.classList.toggle("hidden", !hasScope(needed));
    });
    const badges = $("scope-badges");
    if (badges) {
      badges.textContent = "";
      Array.from(state.scopes).sort().forEach((s) => {
        const span = document.createElement("span");
        span.className = "pill";
        span.textContent = s;
        badges.appendChild(span);
      });
    }
  }

  function confirmAction(title, message) {
    return new Promise((resolve) => {
      state.confirmResolve = resolve;
      $("confirm-title").textContent = title;
      $("confirm-message").textContent = message;
      $("confirm-modal").classList.remove("hidden");
    });
  }

  function settleConfirm(answer) {
    $("confirm-modal").classList.add("hidden");
    const fn = state.confirmResolve;
    state.confirmResolve = null;
    if (fn) fn(Boolean(answer));
  }

  function renderKvGrid(container, entries) {
    container.textContent = "";
    for (const [label, value] of entries) {
      const item = document.createElement("div");
      item.className = "kv-item";
      const lbl = document.createElement("div");
      lbl.className = "kv-label";
      lbl.textContent = String(label);
      const val = document.createElement("div");
      val.className = "kv-value";
      val.textContent = value === undefined || value === null || value === "" ? "-" : String(value);
      item.appendChild(lbl);
      item.appendChild(val);
      container.appendChild(item);
    }
  }

  // Standard MCP JSON-RPC + Slim /v1/ API wrapper
  const api = {
    async rpc(method, params) {
      const id = state.rpcSeq++;
      const res = await fetch("/mcp", {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + state.token,
          "Content-Type": "application/json",
          "Accept": "application/json",
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          params: params || {},
        }),
      });
      if (res.status === 401) {
        throw new Error("unauthorized");
      }
      const doc = await res.json();
      if (doc.error) {
        throw new Error(doc.error.message || "rpc_error");
      }
      return doc.result;
    },

    async callTool(name, args) {
      const result = await this.rpc("tools/call", { name, arguments: args || {} });
      if (result && result.structuredContent !== undefined) {
        return result.structuredContent;
      }
      const first = result && Array.isArray(result.content) ? result.content[0] : null;
      if (first && first.type === "text" && typeof first.text === "string") {
        try {
          return JSON.parse(first.text);
        } catch (_err) {
          return { ok: !result.isError, text: first.text };
        }
      }
      return result || { ok: false, error: "empty_response" };
    },

    async restJson(method, path, body) {
      const opts = {
        method,
        headers: {
          "Authorization": "Bearer " + state.token,
          "Accept": "application/json",
        },
      };
      if (body !== undefined) {
        opts.headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(body);
      }
      const res = await fetch(path, opts);
      if (res.status === 401) throw new Error("unauthorized");
      const data = await res.json().catch(() => ({ ok: false, error: "invalid_json" }));
      if (!res.ok) {
        throw new Error(data.error || "http_" + res.status);
      }
      return data;
    },

    async uploadBinary(path, file, onProgress) {
      return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", path);
        xhr.setRequestHeader("Authorization", "Bearer " + state.token);
        xhr.setRequestHeader("Content-Type", "application/octet-stream");
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable && onProgress) {
            onProgress(Math.round((ev.loaded / ev.total) * 100));
          }
        };
        xhr.onload = () => {
          try {
            const parsed = JSON.parse(xhr.responseText || "{}");
            if (xhr.status >= 200 && xhr.status < 300) resolve(parsed);
            else reject(new Error(parsed.error || "upload_failed_" + xhr.status));
          } catch (_err) {
            reject(new Error("upload_failed_" + xhr.status));
          }
        };
        xhr.onerror = () => reject(new Error("network_error"));
        xhr.send(file);
      });
    },
  };

  // Live H.264 WebCodecs + JPEG fallback stream session (never started for stopped instances)
  class DeviceStreamSession {
    constructor(instance, canvas, fallbackImg, opts) {
      this.instance = instance;
      this.canvas = canvas;
      this.fallbackImg = fallbackImg;
      this.opts = opts || {};
      this.ws = null;
      this.decoder = null;
      this.ctx2d = null;
      this.acc = new XndsFrameAccumulator();
      this.avcConfig = null;
      this.display = { width: 1080, height: 2340, rotation: 0 };
      this.closed = false;
      this.fallbackTimer = null;
      this.reconnectTimer = null;
      this.reconnectAttempt = 0;
      this.hasRenderedFrame = false;
      this.posterLoaded = false;
      this.posterTimer = null;
      this.awaitingKeyframe = true;
      this.lastIdrRequestMs = 0;
      this.frameCount = 0;
      this.lastFpsTick = nowMs();
      this._fetchFallbackOnce = null;
    }

    _emitStatus(status, detail) {
      if (this.opts.onStatus) {
        this.opts.onStatus(status, detail || "");
      }
    }

    isWsOpen() {
      return Boolean(this.ws && this.ws.readyState === WebSocket.OPEN);
    }

    start() {
      this.closed = false;
      this.reconnectAttempt = 0;
      this._emitStatus("connecting", "Opening low-latency H.264 stream...");
      if (typeof VideoDecoder === "undefined") {
        this._startFallback("WebCodecs unavailable in this browser");
        return;
      }
      if (this.opts.queued) {
        state.wsQueue.push(this);
        pumpWsHandshakeQueue();
      } else {
        this._loadInitialPoster();
        this._openWebSocket();
      }
    }

    retryStream() {
      if (this.closed) return;
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (this.fallbackTimer) {
        clearInterval(this.fallbackTimer);
        this.fallbackTimer = null;
      }
      if (this._wallKey) {
        state.wallScheduler.unregister(this._wallKey);
        this._wallKey = null;
      }
      if (this.ws) {
        try { this.ws.close(); } catch (_e) {}
        this.ws = null;
      }
      this.reconnectAttempt = 0;
      this.hasRenderedFrame = false;
      this.awaitingKeyframe = true;
      this.acc.reset();
      this._emitStatus("connecting", "Reopening H.264 stream...");
      this._openWebSocket();
    }

    switchToJpeg() {
      if (this.closed) return;
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      this._startFallback("Manual JPEG preview mode");
    }

    refreshFallbackNow() {
      if (!this.closed && this._fetchFallbackOnce) {
        this._fetchFallbackOnce().catch(() => {});
      }
    }

    async _loadInitialPoster() {
      if (this.closed || this.hasRenderedFrame) return;
      try {
        const maxSz = this.opts.queued ? 360 : 720;
        const res = await fetch(
          "/v1/instances/" + encodeURIComponent(this.instance) + "/screenshot?format=jpeg&quality=75&maxSize=" + maxSz,
          { headers: { "Authorization": "Bearer " + state.token } }
        );
        if (!res.ok || this.closed || this.hasRenderedFrame) return;
        const blob = await res.blob();
        if (this.closed || this.hasRenderedFrame) return;
        const url = URL.createObjectURL(blob);
        if (this.fallbackImg) {
          const prev = this.fallbackImg.dataset.blobUrl;
          this.fallbackImg.src = url;
          this.fallbackImg.dataset.blobUrl = url;
          this.fallbackImg.classList.remove("hidden");
          if (this.canvas) this.canvas.classList.add("hidden");
          if (prev) URL.revokeObjectURL(prev);
          this.posterLoaded = true;
          if (!this.hasRenderedFrame) {
            this._emitStatus(
              this.isWsOpen() ? "waiting_frame" : "connecting",
              "Preview loaded · waiting for live H.264 stream"
            );
          }
        }
      } catch (_err) {
        // Non-fatal: H.264 stream or fallback timer will still display frames.
      }
    }

    _scheduleReconnect(reason) {
      if (this.closed || this.fallbackTimer || this.reconnectTimer) return;
      if (this.opts.queued) {
        this._startFallback(reason);
        return;
      }
      const maxAttempts = 5;
      if (this.reconnectAttempt >= maxAttempts) {
        this._emitStatus("error", reason || "Stream disconnected");
        return;
      }
      this.reconnectAttempt += 1;
      const delayMs = Math.min(4000, 1000 * Math.pow(2, this.reconnectAttempt - 1));
      this._emitStatus(
        "reconnecting",
        "Attempt " + this.reconnectAttempt + "/" + maxAttempts + (reason ? " (" + reason + ")" : "")
      );
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        if (!this.closed && !this.fallbackTimer) {
          this.acc.reset();
          this.awaitingKeyframe = true;
          this._openWebSocket();
        }
      }, delayMs);
    }

    _openWebSocket() {
      if (this.closed) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = proto + "//" + window.location.host + "/v1/instances/" + encodeURIComponent(this.instance) + "/stream";
      let settled = false;
      const settle = () => {
        if (!settled && this.opts.queued) {
          settled = true;
          state.wsInFlight = Math.max(0, state.wsInFlight - 1);
          pumpWsHandshakeQueue();
        }
      };
      this._settleHandshake = settle;
      let ws;
      try {
        ws = new WebSocket(url, [WS_PROTOCOL_VERSION, WS_TOKEN_PREFIX + state.token]);
        ws.binaryType = "arraybuffer";
        this.ws = ws;
      } catch (_err) {
        settle();
        this._startFallback("WebSocket initialization failed");
        return;
      }
      let opened = false;
      ws.onopen = () => {
        if (this.ws !== ws || this.closed) return;
        opened = true;
        this.reconnectAttempt = 0;
        settle();
        if (!this.hasRenderedFrame) {
          this._emitStatus("waiting_frame", "Connected · waiting for first video frame...");
          // For standard Fleet walls (<= 9 tiles), if a brand-new static screen has
          // not produced an H.264 keyframe within 450ms, fetch one lightweight poster
          // without ever burning HTTP budget on dense 16/32-tile walls.
          if (this.opts.queued && state.tileSessions.size <= 9 && !this.posterLoaded && !this.posterTimer) {
            this.posterTimer = setTimeout(() => {
              this.posterTimer = null;
              if (!this.closed && !this.hasRenderedFrame && !this.posterLoaded && state.tileSessions.size <= 9) {
                this._loadInitialPoster();
              }
            }, 450);
          }
        } else {
          this._emitStatus("live", "H.264 live stream active");
        }
        try {
          ws.send(JSON.stringify({ type: "requestIdr" }));
        } catch (_e) {}
      };
      ws.onmessage = (ev) => {
        if (this.ws !== ws || this.closed) return;
        if (!(ev.data instanceof ArrayBuffer)) return;
        let frames = [];
        try {
          frames = this.acc.push(new Uint8Array(ev.data));
        } catch (_err) {
          this._startFallback("Stream frame parse error");
          return;
        }
        for (const f of frames) {
          this._handleFrame(f);
        }
      };
      ws.onerror = () => {
        if (this.ws !== ws) return;
        settle();
        if (!opened && !this.closed) {
          if (this.opts.queued) {
            this._startFallback("WebSocket handshake failed");
          }
        }
      };
      ws.onclose = (ev) => {
        if (this.ws !== ws) return;
        this.ws = null;
        settle();
        if (!this.closed && !this.fallbackTimer) {
          if (this.opts.onFps) this.opts.onFps(0);
          const reason = (ev && ev.reason) || (ev && ev.code ? "code " + ev.code : "connection closed");
          if (ev && ev.code === 1008) {
            this._emitStatus("error", "Stream rejected: " + reason);
            return;
          }
          if (!opened && this.opts.queued) {
            this._startFallback(reason);
          } else {
            this._scheduleReconnect(reason);
          }
        }
      };
    }

    _handleFrame(frame) {
      if (frame.frameType === XNDS_FRAME.DISPLAY_INFO) {
        this.display = parseDisplayInfoPayload(frame.payload);
        this.awaitingKeyframe = true;
        if (this.canvas) {
          this.canvas.width = this.display.width;
          this.canvas.height = this.display.height;
        }
        return;
      }
      if (frame.frameType === XNDS_FRAME.AVC_CONFIG) {
        this.avcConfig = frame.payload;
        this.awaitingKeyframe = true;
        const codec = extractAvcCodecFromAnnexB(frame.payload);
        if (this.decoder) {
          try { this.decoder.close(); } catch (_e) {}
        }
        this.decoder = new VideoDecoder({
          output: (vf) => {
            if (this.closed) {
              vf.close();
              return;
            }
            if (this.canvas) {
              if (!this.ctx2d) {
                this.ctx2d = this.canvas.getContext("2d", { alpha: false, desynchronized: true })
                  || this.canvas.getContext("2d");
              }
              if (this.canvas.width !== vf.displayWidth || this.canvas.height !== vf.displayHeight) {
                this.canvas.width = vf.displayWidth;
                this.canvas.height = vf.displayHeight;
              }
              if (this.ctx2d) this.ctx2d.drawImage(vf, 0, 0);
              this.canvas.classList.remove("hidden");
              if (this.fallbackImg) this.fallbackImg.classList.add("hidden");
            }
            vf.close();
            if (!this.hasRenderedFrame) {
              this.hasRenderedFrame = true;
              this._emitStatus("live", "H.264 live stream active");
            }
            this.frameCount += 1;
            const now = nowMs();
            if (now - this.lastFpsTick >= 1000) {
              const fps = Math.round((this.frameCount * 1000) / (now - this.lastFpsTick));
              this.frameCount = 0;
              this.lastFpsTick = now;
              if (this.opts.onFps) this.opts.onFps(fps);
            }
          },
          error: () => {
            this._startFallback("Video decoder error");
          },
        });
        this.decoder.configure({ codec, optimizeForLatency: true });
        return;
      }
      if (frame.frameType === XNDS_FRAME.AVC_KEYFRAME || frame.frameType === XNDS_FRAME.AVC_DELTA) {
        if (!this.decoder || this.decoder.state !== "configured") return;
        const isKey = frame.frameType === XNDS_FRAME.AVC_KEYFRAME;
        if (!isKey && this.awaitingKeyframe) return;
        // Keep decode latency strictly bounded: if delta frames queue up, shed until next IDR.
        if (!isKey && this.decoder.decodeQueueSize > 3) {
          this.awaitingKeyframe = true;
          const now = nowMs();
          if (now - this.lastIdrRequestMs >= 400) {
            this.lastIdrRequestMs = now;
            this.sendControl({ type: "requestIdr" });
          }
          return;
        }
        const data = isKey ? concatAnnexBConfigAndFrame(this.avcConfig, frame.payload) : frame.payload;
        if (isKey) this.awaitingKeyframe = false;
        try {
          this.decoder.decode(
            new EncodedVideoChunk({
              type: isKey ? "key" : "delta",
              timestamp: frame.ptsUs,
              data,
            })
          );
        } catch (_err) {
          this._startFallback("Video decode failed");
        }
      }
    }

    _startFallback(reason) {
      if (this.closed || this.fallbackTimer || this._wallKey) return;
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (this.ws) {
        try { this.ws.close(); } catch (_e) {}
        this.ws = null;
      }
      this._emitStatus("jpeg", reason ? "JPEG preview (" + reason + ")" : "JPEG preview mode");
      let inFlight = false;
      const fetchOnce = async () => {
        if (this.closed || inFlight) return;
        inFlight = true;
        try {
          const maxSz = this.opts.queued ? 480 : 720;
          const res = await fetch(
            "/v1/instances/" + encodeURIComponent(this.instance) + "/screenshot?format=jpeg&quality=75&maxSize=" + maxSz,
            { headers: { "Authorization": "Bearer " + state.token } }
          );
          if (res.status === 429) {
            const err = new Error("http_429");
            err.status = 429;
            err.retryAfterSeconds = Number.parseFloat(res.headers.get("Retry-After") || "1") || 1;
            throw err;
          }
          if (res.ok && !this.closed) {
            const blob = await res.blob();
            if (this.closed) return;
            const url = URL.createObjectURL(blob);
            if (this.fallbackImg) {
              const prev = this.fallbackImg.dataset.blobUrl;
              this.fallbackImg.src = url;
              this.fallbackImg.dataset.blobUrl = url;
              this.fallbackImg.classList.remove("hidden");
              if (this.canvas) this.canvas.classList.add("hidden");
              if (prev) URL.revokeObjectURL(prev);
              if (!this.hasRenderedFrame) {
                this.hasRenderedFrame = true;
                this._emitStatus("jpeg", "JPEG preview active");
              }
            }
          }
        } finally {
          inFlight = false;
        }
      };
      this._fetchFallbackOnce = fetchOnce;
      if (this.opts.queued) {
        this._wallKey = "wall:" + this.instance;
        state.wallScheduler.register(this._wallKey, fetchOnce);
      } else {
        fetchOnce().catch(() => {});
        this.fallbackTimer = setInterval(() => {
          if (!document.hidden) fetchOnce().catch(() => {});
        }, state.workbenchFallbackMs);
      }
    }

    sendControl(msg) {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify(msg));
        return true;
      }
      return false;
    }

    stop() {
      this.closed = true;
      const qIdx = state.wsQueue.indexOf(this);
      if (qIdx >= 0) state.wsQueue.splice(qIdx, 1);
      if (this._settleHandshake) {
        this._settleHandshake();
        this._settleHandshake = null;
      }
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (this.posterTimer) {
        clearTimeout(this.posterTimer);
        this.posterTimer = null;
      }
      if (this._wallKey) {
        state.wallScheduler.unregister(this._wallKey);
        this._wallKey = null;
      }
      if (this.fallbackTimer) {
        clearInterval(this.fallbackTimer);
        this.fallbackTimer = null;
      }
      if (this.ws) {
        try { this.ws.close(); } catch (_e) {}
        this.ws = null;
      }
      if (this.decoder) {
        try { this.decoder.close(); } catch (_e) {}
        this.decoder = null;
      }
      this.ctx2d = null;
      this._fetchFallbackOnce = null;
      if (this.fallbackImg && this.fallbackImg.dataset.blobUrl) {
        URL.revokeObjectURL(this.fallbackImg.dataset.blobUrl);
        delete this.fallbackImg.dataset.blobUrl;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Authentication & Deep-link Bootstrap
  // ---------------------------------------------------------------------------
  async function authenticate(token) {
    state.token = token.trim();
    if (!state.token) throw new Error("token_required");
    await api.rpc("initialize", {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: "xenoid-workbench", version: "1.0" },
    });
    const listed = await api.rpc("tools/list", {});
    const scopes = inferScopesFromTools(listed.tools || [], listed._meta || {});
    state.scopes = new Set(scopes);
    try {
      sessionStorage.setItem(SESSION_TOKEN_KEY, state.token);
    } catch (_err) {}
    applyScopeVisibility();
    $("auth-gate").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    await refreshFleet();
    startFleetAutoRefresh();

    // Support non-secret `#instance=<name>` deep-link from `xenoid console --instance <name>`.
    const hashMatch = String((window.location && window.location.hash) || "").match(/^#instance=([a-z][a-z0-9-]{0,31})$/);
    if (hashMatch && state.instances.some((i) => i.instanceName === hashMatch[1])) {
      openWorkbench(hashMatch[1]);
    }
  }

  function signOut() {
    stopAllStreams();
    stopFleetAutoRefresh();
    stopLogcatPoll();
    state.token = "";
    state.activeInstance = null;
    state.instances = [];
    state.telemetry.clear();
    state.selected.clear();
    state.wsQueue = [];
    state.wsInFlight = 0;
    try {
      sessionStorage.removeItem(SESSION_TOKEN_KEY);
    } catch (_err) {}
    $("app-shell").classList.add("hidden");
    $("auth-gate").classList.remove("hidden");
    $("token-input").value = "";
    $("auth-error").classList.add("hidden");
  }

  // ---------------------------------------------------------------------------
  // Fleet Management & Rendering
  // ---------------------------------------------------------------------------
  function pumpWsHandshakeQueue() {
    while (state.wsInFlight < WS_HANDSHAKE_CONCURRENCY && state.wsQueue.length > 0) {
      const next = state.wsQueue.shift();
      if (!next || next.closed) continue;
      state.wsInFlight += 1;
      next._openWebSocket();
    }
  }

  function stopTileStreams() {
    state.wsQueue = [];
    state.wallScheduler.clear();
    for (const session of state.tileSessions.values()) {
      session.stop();
    }
    state.tileSessions.clear();
    state.tileElements.clear();
  }

  function stopAllStreams() {
    stopTileStreams();
    if (state.activeSession) {
      state.activeSession.stop();
      state.activeSession = null;
    }
  }

  function startFleetAutoRefresh() {
    stopFleetAutoRefresh();
    state.fleetTimer = setInterval(() => {
      if (document.visibilityState === "visible" && !state.activeInstance && state.token) {
        refreshFleet(true);
      }
    }, 8000);
  }

  function stopFleetAutoRefresh() {
    if (state.fleetTimer) {
      clearInterval(state.fleetTimer);
      state.fleetTimer = null;
    }
  }

  async function refreshFleet(silent) {
    const loader = $("fleet-loading");
    if (!silent && !state.fleetLoadedOnce && loader) {
      loader.classList.remove("hidden");
      $("fleet-empty").classList.add("hidden");
    }
    try {
      const [instRes, fleetRes] = await Promise.all([
        api.restJson("GET", "/v1/instances"),
        api.restJson("GET", "/v1/fleet/status"),
      ]);
      state.fleetLoadedOnce = true;
      state.instances = Array.isArray(instRes.instances) ? instRes.instances : [];
      if (instRes && instRes.limits && instRes.limits.requestsPerMinute) {
        state.wallScheduler.configureBudget(instRes.limits.requestsPerMinute);
        state.workbenchFallbackMs = computeWorkbenchFallbackMs(instRes.limits.requestsPerMinute);
      }
      state.telemetry.clear();
      for (const row of (fleetRes && fleetRes.results) || []) {
        state.telemetry.set(row.instance, row);
      }
      renderFleet();
    } catch (err) {
      if (String(err.message) === "unauthorized") {
        signOut();
        return;
      }
      if (!silent) toast("Fleet refresh failed: " + err.message, "error");
    } finally {
      if (loader) loader.classList.add("hidden");
    }
  }

  function instanceRuntimeState(name) {
    const tel = state.telemetry.get(name);
    if (!tel || !tel.result) return "unknown";
    const rt = tel.result.runtime || {};
    return rt.state || (tel.result.running ? "running" : "stopped");
  }

  function renderFleet() {
    if (!state.token) {
      stopTileStreams();
      clearChildren($("fleet-grid"));
      return;
    }
    const filtered = state.instances.filter((item) =>
      !state.search || item.instanceName.toLowerCase().includes(state.search.toLowerCase())
    );
    const totalPages = Math.max(1, Math.ceil(filtered.length / state.density));
    if (state.page > totalPages) state.page = totalPages;
    const start = (state.page - 1) * state.density;
    const pageItems = filtered.slice(start, start + state.density);
    const visibleNames = new Set(pageItems.map((i) => i.instanceName));

    // Mark all pruned sessions closed BEFORE stopping any in-flight handshake,
    // so freeing a slot never spuriously starts a dropped queued tile.
    const toStop = [];
    for (const [name, session] of Array.from(state.tileSessions.entries())) {
      if (!visibleNames.has(name) || instanceRuntimeState(name) !== "running") {
        session.closed = true;
        toStop.push(session);
        state.tileSessions.delete(name);
      }
    }
    for (const session of toStop) {
      session.stop();
    }
    for (const name of Array.from(state.tileElements.keys())) {
      if (!visibleNames.has(name)) {
        state.tileElements.delete(name);
      }
    }

    const runningCount = state.instances.filter((i) => instanceRuntimeState(i.instanceName) === "running").length;
    $("fleet-stats").textContent = state.instances.length + " instances (" + runningCount + " running)";
    $("selected-count").textContent = state.selected.size + " selected";
    $("page-indicator").textContent = "Page " + state.page + " / " + totalPages;
    $("page-prev-btn").disabled = state.page <= 1;
    $("page-next-btn").disabled = state.page >= totalPages;

    const grid = $("fleet-grid");
    grid.className = "fleet-grid density-" + state.density;
    $("fleet-empty").classList.toggle("hidden", filtered.length > 0);

    const orderedNodes = [];
    for (const item of pageItems) {
      const name = item.instanceName;
      const rtState = instanceRuntimeState(name);
      const isRunning = rtState === "running";
      const existing = state.tileElements.get(name);
      if (existing && existing.isRunning === isRunning) {
        existing.badge.textContent = rtState;
        existing.badge.className = "pill " + (isRunning ? "pill-ok" : "");
        existing.checkbox.checked = state.selected.has(name);
        orderedNodes.push(existing.tile);
        continue;
      }

      const tile = document.createElement("article");
      tile.className = "tile";

      const hdr = document.createElement("div");
      hdr.className = "tile-header";

      const titleWrap = document.createElement("label");
      titleWrap.className = "tile-title";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = state.selected.has(name);
      cb.addEventListener("change", () => {
        if (cb.checked) state.selected.add(name);
        else state.selected.delete(name);
        $("selected-count").textContent = state.selected.size + " selected";
      });
      const titleTxt = document.createElement("span");
      titleTxt.textContent = name;
      titleWrap.appendChild(cb);
      titleWrap.appendChild(titleTxt);

      const badge = document.createElement("span");
      badge.className = "pill " + (isRunning ? "pill-ok" : "");
      badge.textContent = rtState;

      hdr.appendChild(titleWrap);
      hdr.appendChild(badge);
      tile.appendChild(hdr);

      const screen = document.createElement("div");
      screen.className = "tile-screen";
      screen.addEventListener("click", () => openWorkbench(name));

      let tileOverlay = null;
      let tileOverlayLabel = null;
      if (isRunning) {
        const canvas = document.createElement("canvas");
        const img = document.createElement("img");
        img.alt = name + " screen";
        img.className = "hidden";
        tileOverlay = document.createElement("div");
        tileOverlay.className = "tile-loading";
        const spin = document.createElement("span");
        spin.className = "spinner";
        spin.setAttribute("aria-hidden", "true");
        tileOverlayLabel = document.createElement("span");
        tileOverlayLabel.textContent = "Connecting preview...";
        tileOverlay.appendChild(spin);
        tileOverlay.appendChild(tileOverlayLabel);
        screen.appendChild(canvas);
        screen.appendChild(img);
        screen.appendChild(tileOverlay);
        const session = new DeviceStreamSession(name, canvas, img, {
          queued: true,
          onStatus: (status, detail) => {
            if (!tileOverlay || !tileOverlayLabel) return;
            if (((status === "live" || status === "jpeg") && session.hasRenderedFrame) || session.posterLoaded) {
              tileOverlay.classList.add("hidden");
              tileOverlay.classList.remove("tile-loading-error");
            } else if (status === "error") {
              tileOverlay.classList.remove("hidden");
              tileOverlay.classList.add("tile-loading-error");
              tileOverlayLabel.textContent = detail || "Preview unavailable";
            } else if (status === "waiting_frame") {
              tileOverlay.classList.remove("hidden");
              tileOverlay.classList.remove("tile-loading-error");
              tileOverlayLabel.textContent = "Waiting for frame...";
            } else {
              tileOverlay.classList.remove("hidden");
              tileOverlay.classList.remove("tile-loading-error");
              tileOverlayLabel.textContent = status === "jpeg" ? "Loading snapshot..." : "Connecting preview...";
            }
          },
        });
        state.tileSessions.set(name, session);
        session.start();
      } else {
        const off = document.createElement("div");
        off.className = "tile-offline";
        off.textContent = rtState === "stopped" ? "Stopped (click Open or Start)" : "State: " + rtState;
        screen.appendChild(off);
      }
      tile.appendChild(screen);

      const footer = document.createElement("div");
      footer.className = "tile-footer";

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn btn-sm btn-primary";
      openBtn.textContent = "Open";
      openBtn.addEventListener("click", () => openWorkbench(name));
      footer.appendChild(openBtn);

      if (hasScope("control")) {
        const toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.className = "btn btn-sm";
        toggleBtn.textContent = isRunning ? "Stop" : "Start";
        toggleBtn.addEventListener("click", async () => {
          toggleBtn.disabled = true;
          toggleBtn.textContent = isRunning ? "Stopping..." : "Starting...";
          try {
            if (isRunning) {
              toast("Stopping " + name + "...");
              await api.callTool("xenoid_stop", { instance: name });
              toast("Stopped " + name, "ok");
            } else {
              toast("Converging " + name + "... (this may take 15-60s)");
              await api.callTool("xenoid_up", { instance: name });
              toast("Started " + name, "ok");
            }
            await refreshFleet();
          } catch (err) {
            toast(name + ": " + err.message, "error");
            toggleBtn.textContent = isRunning ? "Stop" : "Start";
          } finally {
            toggleBtn.disabled = false;
          }
        });
        footer.appendChild(toggleBtn);
      }

      if (hasScope("admin")) {
        const cloneBtn = document.createElement("button");
        cloneBtn.type = "button";
        cloneBtn.className = "btn btn-sm";
        cloneBtn.textContent = "Clone";
        cloneBtn.addEventListener("click", () => openInstanceModal(name, ""));
        footer.appendChild(cloneBtn);

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-sm btn-danger";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", () => handleDeleteInstance(name));
        footer.appendChild(delBtn);
      }

      tile.appendChild(footer);
      state.tileElements.set(name, { tile, badge, checkbox: cb, isRunning });
      orderedNodes.push(tile);
    }
    clearChildren(grid);
    for (const node of orderedNodes) {
      grid.appendChild(node);
    }
  }

  async function handleDeleteInstance(name) {
    const ok = await confirmAction(
      "Delete Instance '" + name + "'?",
      "This permanently deletes the container, Android /data volume, snapshots, and instance record for '" + name + "'."
    );
    if (!ok) return;
    try {
      await api.restJson("DELETE", "/v1/instances/" + encodeURIComponent(name));
      state.selected.delete(name);
      toast("Deleted instance " + name, "ok");
      if (state.activeInstance === name) {
        closeWorkbench();
      }
      await refreshFleet();
    } catch (err) {
      toast("Delete failed: " + err.message, "error");
    }
  }

  // ---------------------------------------------------------------------------
  // Workbench (Single-Device Deep Lab)
  // ---------------------------------------------------------------------------
  function physicalDisplayDims() {
    const inst = state.activeInstance;
    const item = inst ? state.instances.find((i) => i.instanceName === inst) : null;
    if (item && item.display && Number(item.display.width) > 0 && Number(item.display.height) > 0) {
      return { width: Number(item.display.width), height: Number(item.display.height) };
    }
    if (state.activeSession && state.activeSession.display && state.activeSession.display.width > 0) {
      return state.activeSession.display;
    }
    return { width: 1440, height: 3120 };
  }

  function openWorkbench(name) {
    stopTileStreams();
    state.activeInstance = name;
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, "", "#instance=" + encodeURIComponent(name));
    }
    $("fleet-view").classList.add("hidden");
    $("workbench-view").classList.remove("hidden");
    $("breadcrumb").textContent = "Workbench / " + name;
    $("wb-instance-name").textContent = name;
    refreshWorkbenchHeaderAndStream();
    loadActiveTab();
  }

  function closeWorkbench() {
    stopLogcatPoll();
    if (state.activeSession) {
      state.activeSession.stop();
      state.activeSession = null;
    }
    state.activeInstance = null;
    $("stealth-tainted-banner").classList.add("hidden");
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, "", "/");
    }
    $("workbench-view").classList.add("hidden");
    $("fleet-view").classList.remove("hidden");
    $("breadcrumb").textContent = "Instances";
    refreshFleet();
  }

  function setWorkbenchStage(opts) {
    const overlay = $("wb-stage-overlay");
    if (!overlay) return;
    if (!opts || opts.hidden) {
      overlay.classList.add("hidden");
      overlay.classList.remove("stage-subtle");
      return;
    }
    $("wb-stage-title").textContent = String(opts.title || "Loading...");
    $("wb-stage-detail").textContent = String(opts.detail || "");
    $("wb-stage-spinner").classList.toggle("hidden", opts.spinner === false);
    $("wb-stage-actions").classList.toggle("hidden", !opts.showActions);
    overlay.classList.toggle("stage-subtle", Boolean(opts.subtle));
    overlay.classList.remove("hidden");
  }

  function updateWorkbenchBadges(status) {
    const badge = $("wb-stream-badge");
    const inputBadge = $("wb-input-badge");
    const labels = {
      connecting: ["connecting", "pill pill-info"],
      waiting_frame: ["loading frame", "pill pill-info"],
      live: ["H.264 live", "pill pill-ok"],
      jpeg: ["JPEG preview", "pill pill-warn"],
      reconnecting: ["reconnecting", "pill pill-warn"],
      error: ["stream error", "pill pill-danger"],
      stopped: ["stopped", "pill"],
      converging: ["converging", "pill pill-info"],
      offline: ["offline", "pill"],
    };
    const pair = labels[status] || [String(status || "offline"), "pill"];
    if (badge) {
      badge.textContent = pair[0];
      badge.className = pair[1];
    }
    if (inputBadge) {
      const wsReady = Boolean(state.activeSession && state.activeSession.isWsOpen());
      if (status === "live" || status === "waiting_frame" || status === "jpeg") {
        inputBadge.classList.remove("hidden");
        inputBadge.textContent = wsReady ? "WS input" : "HTTP input";
        inputBadge.className = "pill " + (wsReady ? "pill-ok" : "pill-warn");
      } else {
        inputBadge.classList.add("hidden");
      }
    }
  }

  function setWorkbenchLifecycleBusy(busy, title, detail) {
    state.workbenchBusy = Boolean(busy);
    for (const id of ["wb-up-btn", "wb-stop-btn", "wb-overlay-up-btn", "wb-delete-btn", "device-regen-btn"]) {
      const el = $(id);
      if (el) el.disabled = Boolean(busy);
    }
    if (busy) {
      $("wb-offline-overlay").classList.add("hidden");
      updateWorkbenchBadges("converging");
      setWorkbenchStage({
        title: title || "Working...",
        detail: detail || "Please wait while the runtime updates.",
        spinner: true,
        subtle: false,
        showActions: false,
      });
    }
  }

  function startWorkbenchStream(inst) {
    const canvas = $("wb-canvas");
    const fallbackImg = $("wb-fallback-img");
    const offlineOverlay = $("wb-offline-overlay");
    offlineOverlay.classList.add("hidden");
    canvas.classList.remove("hidden");
    fallbackImg.classList.add("hidden");
    const session = new DeviceStreamSession(inst, canvas, fallbackImg, {
      onStatus: (s, detail) => {
        if (state.activeSession !== session || state.workbenchBusy) return;
        updateWorkbenchBadges(s);
        if (s === "live") {
          setWorkbenchStage({ hidden: true });
        } else if (s === "jpeg") {
          if (session.hasRenderedFrame) {
            setWorkbenchStage({ hidden: true });
          } else {
            setWorkbenchStage({
              title: "Loading JPEG preview...",
              detail: detail || "Fetching frame from device",
              spinner: true,
              subtle: false,
              showActions: false,
            });
          }
        } else if (s === "connecting") {
          setWorkbenchStage({
            title: session.posterLoaded ? "Connecting live H.264 stream..." : "Connecting to " + inst + "...",
            detail: detail || "Opening low-latency WebSocket display stream",
            spinner: true,
            subtle: session.posterLoaded,
            showActions: false,
          });
        } else if (s === "waiting_frame") {
          setWorkbenchStage({
            title: session.posterLoaded ? "Live WS input ready · waiting for H.264 redraw" : "Waiting for first video frame...",
            detail: detail || "Connected · awaiting display redraw",
            spinner: true,
            subtle: session.posterLoaded,
            showActions: false,
          });
        } else if (s === "reconnecting") {
          setWorkbenchStage({
            title: "Reconnecting stream...",
            detail: detail || "Restoring live H.264 display",
            spinner: true,
            subtle: false,
            showActions: true,
          });
        } else if (s === "error" || s === "offline") {
          setWorkbenchStage({
            title: "Display stream unavailable",
            detail: detail || "Could not connect to live H.264 stream",
            spinner: false,
            subtle: false,
            showActions: true,
          });
        }
      },
      onFps: (fps) => {
        if (state.activeSession === session) {
          $("wb-fps-badge").textContent = fps + " fps";
        }
      },
    });
    state.activeSession = session;
    session.start();
  }

  async function refreshWorkbenchHeaderAndStream() {
    const inst = state.activeInstance;
    if (!inst) return;
    if (state.activeSession) {
      state.activeSession.stop();
      state.activeSession = null;
    }
    const canvas = $("wb-canvas");
    const fallbackImg = $("wb-fallback-img");
    const offlineOverlay = $("wb-offline-overlay");
    offlineOverlay.classList.add("hidden");
    $("wb-fps-badge").textContent = "0 fps";

    // Use already-known Fleet runtime state so live H.264 streaming and WS input
    // start immediately at t=0ms instead of blocking 5-8s behind xenoid_status.
    const knownState = instanceRuntimeState(inst);
    if (knownState === "stopped") {
      canvas.classList.add("hidden");
      fallbackImg.classList.add("hidden");
      setWorkbenchStage({ hidden: true });
      $("wb-offline-title").textContent = "Instance '" + inst + "' is stopped";
      offlineOverlay.classList.remove("hidden");
      $("wb-state-pill").textContent = "stopped";
      $("wb-state-pill").className = "pill pill-warn";
      updateWorkbenchBadges("stopped");
    } else {
      $("wb-state-pill").textContent = knownState === "running" ? "running" : "checking";
      $("wb-state-pill").className = "pill " + (knownState === "running" ? "pill-ok" : "pill-info");
      startWorkbenchStream(inst);
    }

    // Verify taint & runtime state asynchronously without blocking display or contending on locks.
    try {
      const insp = await api.callTool("xenoid_inspect", { instance: inst, op: "status" }).catch(() => null);
      if (state.activeInstance !== inst) return;
      const tainted = Boolean(insp && insp.ok && insp.inspectionClean === false);
      $("stealth-tainted-banner").classList.toggle("hidden", !tainted);
      if (tainted) {
        const reasons = [];
        if (insp.processesActive) reasons.push("Frida running");
        if (insp.caOverlayPresent) reasons.push("System CA mounted");
        if (insp.artifactsPresent) reasons.push("Artifacts present");
        if (insp.restartRequired) reasons.push("Restart required");
        $("tainted-reason").textContent = reasons.join(" · ") || "Inspection state is active.";
      }
      if (knownState === "unknown") {
        const st = await api.callTool("xenoid_status", { instance: inst });
        if (state.activeInstance !== inst) return;
        const rt = (st && st.runtime) || {};
        const stName = rt.state || (st && st.running ? "running" : "stopped");
        const running = stName === "running";
        const pill = $("wb-state-pill");
        pill.textContent = stName;
        pill.className = "pill " + (running ? "pill-ok" : "pill-warn");
        if (!running) {
          if (state.activeSession) {
            state.activeSession.stop();
            state.activeSession = null;
          }
          canvas.classList.add("hidden");
          fallbackImg.classList.add("hidden");
          setWorkbenchStage({ hidden: true });
          $("wb-offline-title").textContent = "Instance '" + inst + "' is stopped";
          offlineOverlay.classList.remove("hidden");
          updateWorkbenchBadges("stopped");
        }
      }
    } catch (_err) {
      $("stealth-tainted-banner").classList.add("hidden");
    }
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-tab") === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + tabName);
    });
    if (tabName !== "debug") stopLogcatPoll();
    loadActiveTab();
  }

  function loadActiveTab() {
    if (!state.activeInstance) return;
    if (state.activeTab === "apps") loadApps();
    else if (state.activeTab === "identity") loadIdentityAndNetwork();
    else if (state.activeTab === "camera") loadCamera();
    else if (state.activeTab === "automation") loadAutomationJobs();
    else if (state.activeTab === "snapshots") loadSnapshots();
    else if (state.activeTab === "debug") loadLogcat();
    else if (state.activeTab === "inspect") loadInspect();
  }

  // --- Tab: Apps ---
  async function loadApps() {
    const inst = state.activeInstance;
    const scope = $("apps-scope-select").value;
    const query = ($("apps-search-input").value || "").trim().toLowerCase();
    const list = $("apps-list");
    renderLoading(list, "Loading installed packages...");
    try {
      const res = await api.callTool("xenoid_app_query", { instance: inst, op: "list", scope });
      const pkgs = ((res && res.packages) || []).filter((p) =>
        !query || String(p.package || "").toLowerCase().includes(query)
      );
      list.textContent = "";
      if (!pkgs.length) {
        list.textContent = "No matching packages.";
        return;
      }
      for (const p of pkgs) {
        const pkg = String(p.package || "");
        const row = document.createElement("div");
        row.className = "list-row";
        const main = document.createElement("div");
        main.className = "list-row-main";
        const title = document.createElement("div");
        title.className = "list-row-title";
        title.textContent = pkg;
        const sub = document.createElement("div");
        sub.className = "list-row-sub";
        sub.textContent = (p.system ? "system" : "third-party") + (p.enabled === false ? " · disabled" : "");
        main.appendChild(title);
        main.appendChild(sub);
        row.appendChild(main);

        if (hasScope("control")) {
          const actions = document.createElement("div");
          actions.className = "toolbar-group";
          const mk = (label, cls, fn) => {
            const b = document.createElement("button");
            b.type = "button";
            b.className = "btn btn-sm " + cls;
            b.textContent = label;
            b.addEventListener("click", fn);
            return b;
          };
          actions.appendChild(mk("Launch", "btn-primary", async () => {
            try {
              await api.callTool("xenoid_app_control", { instance: inst, op: "launch", package: pkg });
              toast("Launched " + pkg, "ok");
            } catch (e) { toast(e.message, "error"); }
          }));
          actions.appendChild(mk("Stop", "", async () => {
            try {
              await api.callTool("xenoid_app_control", { instance: inst, op: "stop", package: pkg });
              toast("Stopped " + pkg, "ok");
            } catch (e) { toast(e.message, "error"); }
          }));
          actions.appendChild(mk("Clear", "", async () => {
            if (!(await confirmAction("Clear App Data?", "Wipe all user data and cache for " + pkg + "?"))) return;
            try {
              await api.callTool("xenoid_app_control", { instance: inst, op: "clear", package: pkg });
              toast("Cleared data for " + pkg, "ok");
            } catch (e) { toast(e.message, "error"); }
          }));
          if (!p.system) {
            actions.appendChild(mk("Uninstall", "btn-danger", async () => {
              if (!(await confirmAction("Uninstall App?", "Permanently uninstall " + pkg + " and remove its data?"))) return;
              try {
                await api.callTool("xenoid_app_control", { instance: inst, op: "uninstall", package: pkg });
                toast("Uninstalled " + pkg, "ok");
                loadApps();
              } catch (e) { toast(e.message, "error"); }
            }));
          }
          row.appendChild(actions);
        }
        list.appendChild(row);
      }
    } catch (err) {
      list.textContent = "Failed: " + err.message;
    }
  }

  async function uploadApk(file) {
    const inst = state.activeInstance;
    if (!inst || !file) return;
    $("apk-progress-wrap").classList.remove("hidden");
    $("apk-progress-label").textContent = "0%";
    try {
      const res = await api.uploadBinary(
        "/v1/instances/" + encodeURIComponent(inst) + "/apk",
        file,
        (pct) => { $("apk-progress-label").textContent = pct + "%"; }
      );
      toast(res.ok ? "Installed " + file.name : "Install failed: " + (res.error || "error"), res.ok ? "ok" : "error");
      loadApps();
    } catch (err) {
      toast("APK upload failed: " + err.message, "error");
    } finally {
      $("apk-progress-wrap").classList.add("hidden");
    }
  }

  // --- Tab: Identity & Network ---
  async function loadIdentityAndNetwork() {
    const inst = state.activeInstance;
    if (!inst) return;
    renderLoading($("device-identity-kv"), "Loading device identity & network...");
    const [locList, locStat, devRes, gRes, proxyStat, proxyNodes, netRes] = await Promise.all([
      api.callTool("xenoid_location", { instance: inst, op: "list" }).catch(() => null),
      api.callTool("xenoid_location", { instance: inst, op: "status" }).catch(() => null),
      api.callTool("xenoid_device", { instance: inst, op: "collect" }).catch(() => null),
      api.callTool("xenoid_google_services", { instance: inst, op: "status" }).catch(() => null),
      api.callTool("xenoid_proxy", { instance: inst, op: "status" }).catch(() => null),
      api.callTool("xenoid_proxy", { instance: inst, op: "list" }).catch(() => null),
      api.callTool("xenoid_network_shaping", { instance: inst, op: "status" }).catch(() => null),
    ]);

    const activeCountry = (locStat && locStat.host && (locStat.host.activeCountry || locStat.host.desiredCountry)) || "";
    $("location-status-badge").textContent = activeCountry || "unknown";
    const cards = $("country-cards");
    cards.textContent = "";
    for (const c of (locList && locList.countries) || []) {
      const code = String(c.country || c.code || "");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "country-card" + (code === activeCountry ? " active" : "");
      const cc = document.createElement("div");
      cc.className = "country-code";
      cc.textContent = code;
      const meta = document.createElement("div");
      meta.className = "country-meta";
      meta.textContent = String(c.carrier || c.operatorName || c.name || "");
      btn.appendChild(cc);
      btn.appendChild(meta);
      btn.addEventListener("click", async () => {
        if (!hasScope("control")) return;
        const ok = await confirmAction(
          "Switch Location to " + code + "?",
          "Switching country recreates the Android container via ConvergenceExecutor to apply new SIM, carrier, locale, and timezone. Running apps will restart."
        );
        if (!ok) return;
        try {
          toast("Converging location to " + code + "...");
          const res = await api.callTool("xenoid_location", { instance: inst, op: "set_country", country: code });
          toast(res.ok ? "Location converged to " + code : "Location switch failed: " + res.error, res.ok ? "ok" : "error");
          await refreshWorkbenchHeaderAndStream();
          await loadIdentityAndNetwork();
        } catch (err) {
          toast("Location error: " + err.message, "error");
        }
      });
      cards.appendChild(btn);
    }

    const props = (devRes && (devRes.props || devRes.identity || devRes)) || {};
    const ids = (devRes && devRes.ids) || {};
    renderKvGrid($("device-identity-kv"), [
      ["Model", props["ro.product.model"] || props.model || "Pixel 6 Pro"],
      ["Device", props["ro.product.device"] || props.device || "raven"],
      ["Android ID", ids.android_id || props.androidId],
      ["Serial", props["ro.serialno"] || props.serial],
      ["Locale", (devRes && devRes.locale) || props["persist.sys.locale"]],
      ["Timezone", (devRes && devRes.timezone) || props["persist.sys.timezone"]],
    ]);

    renderKvGrid($("google-status-kv"), [
      ["Google Provider", gRes && gRes.provider],
      ["Google State", gRes && gRes.state],
      ["Ready", gRes && String(Boolean(gRes.ready))],
      ["Store Model", gRes && gRes.storeImplementation],
    ]);

    const rep = (proxyStat && proxyStat.report) || proxyStat || {};
    renderKvGrid($("proxy-status-kv"), [
      ["Proxy Enabled", String(Boolean(rep.enabled))],
      ["State", rep.state],
      ["Selected Node", rep.selectedNode],
      ["Nodes", rep.nodeCount],
      ["IPv6", rep.ipv6Allowed === undefined ? "-" : String(rep.ipv6Allowed)],
      ["UDP", rep.udpAllowed === undefined ? "-" : String(rep.udpAllowed)],
    ]);

    const nodeSelect = $("proxy-node-select");
    nodeSelect.textContent = "";
    const defOpt = document.createElement("option");
    defOpt.value = "";
    defOpt.textContent = "Select observed node...";
    nodeSelect.appendChild(defOpt);
    for (const node of (proxyNodes && proxyNodes.nodes) || []) {
      const opt = document.createElement("option");
      opt.value = node;
      opt.textContent = node;
      if (node === rep.selectedNode) opt.selected = true;
      nodeSelect.appendChild(opt);
    }

    const netActive = Boolean(
      netRes &&
      (netRes.active || (netRes.profile && netRes.profile !== "clear" && netRes.profile !== "normal"))
    );
    const netBadge = $("netem-status-badge");
    netBadge.textContent = netActive ? String(netRes.profile || "active") : "clear";
    netBadge.className = "pill " + (netActive ? "pill-warn" : "pill-ok");
  }

  // --- Tab: Camera ---
  async function loadCamera() {
    const inst = state.activeInstance;
    if (!inst) return;
    renderLoading($("camera-status-kv"), "Loading camera status...");
    try {
      const res = await api.callTool("xenoid_camera", { instance: inst, op: "status" });
      if (res && res.mode) $("camera-mode-select").value = res.mode;
      renderKvGrid($("camera-status-kv"), [
        ["Active", String(Boolean(res && res.active))],
        ["Mode", res && res.mode],
        ["Photo Configured", String(Boolean(res && res.photoConfigured))],
        ["Video Configured", String(Boolean(res && res.videoConfigured))],
        ["Generation", res && res.generation],
      ]);
    } catch (err) {
      toast("Camera status failed: " + err.message, "error");
    }
  }

  // --- Tab: Automation ---
  async function loadAutomationJobs() {
    const inst = state.activeInstance;
    if (!inst) return;
    const box = $("auto-jobs-list");
    renderLoading(box, "Loading automation jobs...");
    try {
      const res = await api.callTool("xenoid_automation_job", { instance: inst, op: "list" });
      const jobs = (res && res.jobs) || [];
      box.textContent = "";
      if (!jobs.length) {
        box.textContent = "No automation jobs recorded.";
        return;
      }
      for (const j of jobs) {
        const row = document.createElement("div");
        row.className = "list-row";
        const main = document.createElement("div");
        main.className = "list-row-main";
        const t = document.createElement("div");
        t.className = "list-row-title";
        t.textContent = (j.name || "job") + " · " + (j.jobId || "").slice(0, 12);
        const s = document.createElement("div");
        s.className = "list-row-sub";
        s.textContent = "Status: " + (j.status || "unknown") + (j.error ? " · " + j.error : "");
        main.appendChild(t);
        main.appendChild(s);
        row.appendChild(main);
        if (j.status === "running") state.activeJobId = j.jobId;
        box.appendChild(row);
      }
    } catch (err) {
      box.textContent = "Failed: " + err.message;
    }
  }

  // --- Tab: Snapshots ---
  async function loadSnapshots() {
    const inst = state.activeInstance;
    if (!inst) return;
    const box = $("snapshot-list");
    renderLoading(box, "Loading snapshots...");
    try {
      const res = await api.callTool("xenoid_snapshot", { instance: inst, op: "list" });
      const snaps = (res && res.snapshots) || [];
      box.textContent = "";
      if (!snaps.length) {
        box.textContent = "No snapshots saved for this instance.";
        return;
      }
      for (const s of snaps) {
        const row = document.createElement("div");
        row.className = "list-row";
        const main = document.createElement("div");
        main.className = "list-row-main";
        const title = document.createElement("div");
        title.className = "list-row-title";
        title.textContent = s.name + (s.countryCode ? " [" + s.countryCode + "]" : "");
        const sub = document.createElement("div");
        sub.className = "list-row-sub";
        const mb = typeof s.allocatedBytes === "number" ? (s.allocatedBytes / (1024 * 1024)).toFixed(1) + " MiB" : "";
        sub.textContent = [s.createdAt ? s.createdAt.slice(0, 19).replace("T", " ") : "", mb, s.description || ""].filter(Boolean).join(" · ");
        main.appendChild(title);
        main.appendChild(sub);
        row.appendChild(main);

        const actions = document.createElement("div");
        actions.className = "toolbar-group";
        if (hasScope("control")) {
          const restoreBtn = document.createElement("button");
          restoreBtn.type = "button";
          restoreBtn.className = "btn btn-sm btn-primary";
          restoreBtn.textContent = "Restore";
          restoreBtn.addEventListener("click", async () => {
            if (!(await confirmAction("Restore Snapshot '" + s.name + "'?", "This replaces live Android /data and device/location state with snapshot '" + s.name + "'."))) return;
            try {
              toast("Restoring snapshot " + s.name + "...");
              await api.callTool("xenoid_snapshot", { instance: inst, op: "restore", name: s.name });
              toast("Restored " + s.name, "ok");
              await refreshWorkbenchHeaderAndStream();
            } catch (e) { toast("Restore failed: " + e.message, "error"); }
          });
          actions.appendChild(restoreBtn);
        }
        if (hasScope("admin")) {
          const cloneBtn = document.createElement("button");
          cloneBtn.type = "button";
          cloneBtn.className = "btn btn-sm";
          cloneBtn.textContent = "Clone To...";
          cloneBtn.addEventListener("click", () => openInstanceModal(inst, s.name));
          actions.appendChild(cloneBtn);
        }
        if (hasScope("control")) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-sm btn-danger";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            if (!(await confirmAction("Delete Snapshot '" + s.name + "'?", "Permanently remove snapshot '" + s.name + "'?"))) return;
            try {
              await api.callTool("xenoid_snapshot", { instance: inst, op: "delete", name: s.name });
              toast("Deleted snapshot " + s.name, "ok");
              loadSnapshots();
            } catch (e) { toast("Delete failed: " + e.message, "error"); }
          });
          actions.appendChild(delBtn);
        }
        row.appendChild(actions);
        box.appendChild(row);
      }
    } catch (err) {
      box.textContent = "Failed: " + err.message;
    }
  }

  // --- Tab: Debug (read scope) ---
  async function loadUiTree() {
    const inst = state.activeInstance;
    if (!inst) return;
    const box = $("ui-tree-box");
    renderLoading(box, "Dumping live UI hierarchy...");
    try {
      const res = await api.callTool("xenoid_ui_dump", { instance: inst });
      const root = (res && (res.root || res.tree || res.hierarchy)) || res;
      state.lastUiTree = root;
      box.textContent = "";
      const renderNode = (node, depth) => {
        if (!node || typeof node !== "object") return;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "tree-node";
        const pad = "  ".repeat(Math.min(depth, 10));
        const cls = String(node.class || node.className || "View").split(".").pop();
        const extra = [node.id ? "#" + node.id : "", node.text ? '"' + node.text + '"' : ""].filter(Boolean).join(" ");
        btn.textContent = pad + cls + (extra ? " " + extra : "");
        btn.addEventListener("click", () => {
          renderKvGrid($("ui-node-detail"), [
            ["Class", node.class || node.className],
            ["ID", node.id],
            ["Text", node.text],
            ["Desc", node.desc || node.contentDesc],
            ["Bounds", JSON.stringify(node.bounds || [])],
            ["Selector", JSON.stringify(buildUiSelector(node))],
          ]);
          const overlay = $("wb-ui-overlay");
          const bounds = parseBounds(node.bounds);
          if (overlay && overlay.getContext && bounds) {
            const disp = physicalDisplayDims();
            overlay.width = disp.width || 1440;
            overlay.height = disp.height || 3120;
            const ctx = overlay.getContext("2d");
            if (ctx) {
              ctx.clearRect(0, 0, overlay.width, overlay.height);
              ctx.strokeStyle = "#4f8cff";
              ctx.lineWidth = Math.max(4, Math.round(overlay.width / 180));
              ctx.fillStyle = "rgba(79, 140, 255, 0.16)";
              const bw = Math.max(1, bounds[2] - bounds[0]);
              const bh = Math.max(1, bounds[3] - bounds[1]);
              ctx.fillRect(bounds[0], bounds[1], bw, bh);
              ctx.strokeRect(bounds[0], bounds[1], bw, bh);
            }
            overlay.classList.remove("hidden");
          }
        });
        box.appendChild(btn);
        for (const c of Array.isArray(node.children) ? node.children : []) {
          renderNode(c, depth + 1);
        }
      };
      renderNode(root, 0);
    } catch (err) {
      box.textContent = "UI dump failed: " + err.message;
    }
  }

  async function loadLogcat() {
    const inst = state.activeInstance;
    if (!inst) return;
    if (!$("logcat-output").textContent) {
      $("logcat-output").textContent = "Loading logcat...";
    }
    try {
      const args = {
        instance: inst,
        level: $("logcat-level-select").value || "I",
        lines: 200,
      };
      const pkg = ($("logcat-pkg-input").value || "").trim();
      const tag = ($("logcat-tag-input").value || "").trim();
      if (pkg) args.package = pkg;
      if (tag) args.tag = tag;
      const res = await api.callTool("xenoid_logcat", args);
      const lines = (res && res.lines) || [];
      $("logcat-output").textContent = lines.length ? lines.join("\n") : "(no matching logcat lines)";
    } catch (err) {
      $("logcat-output").textContent = "Logcat error: " + err.message;
    }
  }

  function stopLogcatPoll() {
    if (state.logcatTimer) {
      clearInterval(state.logcatTimer);
      state.logcatTimer = null;
      const btn = $("logcat-poll-btn");
      if (btn) btn.textContent = "Poll: Off";
    }
  }

  // --- Tab: Inspect (inspect scope) ---
  async function loadInspect() {
    const inst = state.activeInstance;
    if (!inst || !hasScope("inspect")) return;
    const [insp, cap, ca] = await Promise.all([
      api.callTool("xenoid_inspect", { instance: inst, op: "status" }).catch(() => null),
      api.callTool("xenoid_capture", { instance: inst, op: "status" }).catch(() => null),
      api.callTool("xenoid_inspect", { instance: inst, op: "ca_list" }).catch(() => null),
    ]);

    const clean = Boolean(insp && insp.inspectionClean);
    const cleanBadge = $("inspect-clean-badge");
    cleanBadge.textContent = clean ? "clean" : "tainted";
    cleanBadge.className = "pill " + (clean ? "pill-ok" : "pill-warn");
    $("stealth-tainted-banner").classList.toggle("hidden", clean);

    const frida = (insp && insp.frida) || {};
    renderKvGrid($("frida-status-kv"), [
      ["Frida Active", String(Boolean(frida.active))],
      ["Live Running", String(Boolean(frida.liveFridaRunning))],
      ["CA Overlay", String(Boolean(insp && insp.caOverlayPresent))],
      ["Restart Needed", String(Boolean(insp && insp.restartRequired))],
    ]);

    const capRunning = Boolean(cap && (cap.active || cap.running || cap.state === "running"));
    const capReady = Boolean(cap && !capRunning && cap.captureId && Number(cap.bytes || 0) >= 24);
    state.captureState = capRunning ? "running" : (capReady ? "finalized" : "idle");
    const pcapBadge = $("pcap-status-badge");
    pcapBadge.textContent = capRunning ? "capturing" : (capReady ? "ready (" + cap.bytes + " B)" : "idle");
    pcapBadge.className = "pill " + (capRunning ? "pill-warn" : (capReady ? "pill-ok" : ""));
    $("pcap-download-btn").disabled = !capReady;

    const caBox = $("ca-list");
    caBox.textContent = "";
    const certs = (ca && ca.installedCerts) || [];
    if (!certs.length) {
      caBox.textContent = "No custom system CAs installed.";
    } else {
      for (const c of certs) {
        const row = document.createElement("div");
        row.className = "list-row";
        const main = document.createElement("div");
        main.className = "list-row-main";
        const t = document.createElement("div");
        t.className = "list-row-title";
        t.textContent = String(c.subject || c.id || c.sha256 || "CA");
        const s = document.createElement("div");
        s.className = "list-row-sub";
        s.textContent = String(c.sha256 || "");
        main.appendChild(t);
        main.appendChild(s);
        row.appendChild(main);
        caBox.appendChild(row);
      }
    }
  }

  async function runFullCleanup() {
    const inst = state.activeInstance;
    if (!inst) return;
    const ok = await confirmAction(
      "Full Inspection Cleanup & Restart?",
      "Stops Frida, removes System CA overlays, clears captures, and restarts '" + inst + "' to restore a clean stealth runtime."
    );
    if (!ok) return;
    try {
      toast("Cleaning inspection state and restarting " + inst + "...");
      const res = await api.callTool("xenoid_inspect", { instance: inst, op: "cleanup" });
      toast(res.ok ? "Runtime is clean again" : "Cleanup failed: " + res.error, res.ok ? "ok" : "error");
      await refreshWorkbenchHeaderAndStream();
      if (state.activeTab === "inspect") await loadInspect();
    } catch (err) {
      toast("Cleanup error: " + err.message, "error");
    }
  }

  // --- New / Clone Instance Modal ---
  function openInstanceModal(sourceInst, sourceSnap) {
    $("instance-modal-title").textContent = sourceInst ? "Clone Instance from '" + sourceInst + "'" : "New Instance";
    $("inst-name-input").value = "";
    const sel = $("inst-source-select");
    sel.textContent = "";
    const fresh = document.createElement("option");
    fresh.value = "";
    fresh.textContent = "Fresh clean-room instance";
    sel.appendChild(fresh);
    for (const item of state.instances) {
      const opt = document.createElement("option");
      opt.value = item.instanceName;
      opt.textContent = item.instanceName;
      if (item.instanceName === sourceInst) opt.selected = true;
      sel.appendChild(opt);
    }
    $("inst-snapshot-input").value = sourceSnap || "";
    $("inst-country-select").value = "";
    $("inst-cpus-input").value = "";
    $("inst-mem-input").value = "";
    $("inst-nogoogle-cb").checked = false;
    $("inst-keepid-cb").checked = false;
    $("instance-modal").classList.remove("hidden");
    $("inst-name-input").focus();
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  function bindEvents() {
    $("auth-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      $("auth-error").classList.add("hidden");
      try {
        await authenticate($("token-input").value);
      } catch (err) {
        $("auth-error").textContent = "Authentication failed: " + err.message;
        $("auth-error").classList.remove("hidden");
      }
    });

    $("auth-paste-btn").addEventListener("click", async () => {
      $("auth-error").classList.add("hidden");
      try {
        if (!navigator.clipboard || !navigator.clipboard.readText) {
          throw new Error("clipboard_unavailable — paste token manually");
        }
        const text = (await navigator.clipboard.readText()).trim();
        if (!text) throw new Error("clipboard_empty");
        $("token-input").value = text;
        await authenticate(text);
      } catch (err) {
        $("auth-error").textContent = "Paste & Sign In: " + err.message;
        $("auth-error").classList.remove("hidden");
        $("token-input").focus();
      }
    });

    $("logout-btn").addEventListener("click", signOut);
    $("nav-fleet-btn").addEventListener("click", () => { if (state.activeInstance) closeWorkbench(); });
    $("wb-back-btn").addEventListener("click", closeWorkbench);
    $("refresh-fleet-btn").addEventListener("click", () => refreshFleet());
    $("new-instance-btn").addEventListener("click", () => openInstanceModal("", ""));
    $("banner-cleanup-btn").addEventListener("click", runFullCleanup);

    $("confirm-cancel-btn").addEventListener("click", () => settleConfirm(false));
    $("confirm-ok-btn").addEventListener("click", () => settleConfirm(true));
    $("health-close-btn").addEventListener("click", () => $("health-modal").classList.add("hidden"));

    // Fleet controls
    $("fleet-search").addEventListener("input", (ev) => {
      state.search = ev.target.value || "";
      state.page = 1;
      renderFleet();
    });
    $("density-select").addEventListener("change", (ev) => {
      state.density = Number(ev.target.value) || 9;
      state.page = 1;
      renderFleet();
    });
    $("page-prev-btn").addEventListener("click", () => { state.page = Math.max(1, state.page - 1); renderFleet(); });
    $("page-next-btn").addEventListener("click", () => { state.page += 1; renderFleet(); });
    $("select-all-btn").addEventListener("click", () => {
      state.instances.forEach((i) => state.selected.add(i.instanceName));
      renderFleet();
    });
    $("clear-selection-btn").addEventListener("click", () => {
      state.selected.clear();
      renderFleet();
    });

    const runBatch = async (op, extra) => {
      const targets = Array.from(state.selected);
      if (!targets.length) {
        toast("Select at least one instance first.", "warn");
        return;
      }
      try {
        toast("Running fleet " + op + " on " + targets.length + " instance(s)...");
        const res = await api.callTool("xenoid_fleet", { op, instances: targets, ...(extra || {}) });
        toast(res.ok ? "Fleet " + op + " succeeded" : "Fleet " + op + " completed with errors", res.ok ? "ok" : "warn");
        await refreshFleet();
      } catch (err) {
        toast("Fleet error: " + err.message, "error");
      }
    };
    $("batch-start-btn").addEventListener("click", () => runBatch("up"));
    $("batch-stop-btn").addEventListener("click", () => runBatch("stop"));
    $("batch-location-btn").addEventListener("click", async () => {
      const country = $("batch-location-select").value;
      if (!country) return;
      if (!(await confirmAction("Batch Switch Location to " + country + "?", "Selected running instances will recreate containers to apply " + country + "."))) return;
      runBatch("location", { countryCode: country, converge: true });
    });
    $("batch-snapshot-btn").addEventListener("click", () => {
      const snap = window.prompt("Snapshot name (lowercase letters, digits, -, _):");
      if (snap && snap.trim()) runBatch("snapshot", { operation: "create", snapshotName: snap.trim() });
    });

    // Instance create/clone modal
    $("inst-cancel-btn").addEventListener("click", () => $("instance-modal").classList.add("hidden"));
    $("instance-modal-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const name = $("inst-name-input").value.trim();
      const arch = $("inst-archetype-select") ? $("inst-archetype-select").value.trim() : "";
      const source = $("inst-source-select").value.trim();
      const snap = $("inst-snapshot-input").value.trim();
      const country = $("inst-country-select").value.trim();
      const cpus = Number($("inst-cpus-input").value);
      const mem = Number($("inst-mem-input").value);
      const payload = { name };
      if (source) {
        payload.fromInstance = source;
        payload.cloneData = true;
        if (snap) payload.fromSnapshot = snap;
        if ($("inst-keepid-cb").checked) payload.keepDeviceIdentity = true;
      } else if (arch) {
        payload.archetype = arch;
      }
      if (country) payload.country = country;
      if ($("inst-nogoogle-cb").checked) payload.noGoogleServices = true;
      const overrides = {};
      if (cpus > 0) overrides.cpus = cpus;
      if (mem >= 1024) overrides.memory_mb = mem;
      if (Object.keys(overrides).length) payload.overrides = overrides;

      try {
        await api.restJson("POST", "/v1/instances", payload);
        $("instance-modal").classList.add("hidden");
        toast("Created instance " + name, "ok");
        await refreshFleet();
      } catch (err) {
        toast("Create failed: " + err.message, "error");
      }
    });

    // Workbench lifecycle buttons & stream recovery controls
    $("wb-stage-retry-btn").addEventListener("click", () => {
      if (state.activeSession) {
        state.activeSession.retryStream();
      } else {
        refreshWorkbenchHeaderAndStream();
      }
    });
    $("wb-stage-jpeg-btn").addEventListener("click", () => {
      if (state.activeSession) {
        state.activeSession.switchToJpeg();
      }
    });
    const convergeActive = async () => {
      const inst = state.activeInstance;
      if (!inst || state.workbenchBusy) return;
      const skipBuild = $("wb-skip-build-cb").checked;
      setWorkbenchLifecycleBusy(
        true,
        "Converging " + inst + "...",
        "Starting runtime, protection layers, and identity checks (15-60s)"
      );
      toast("Converging " + inst + "...");
      try {
        const res = await api.callTool("xenoid_up", { instance: inst, skipBuild });
        toast(res.ok ? inst + " is ready" : "Converge failed: " + (res.error || "error"), res.ok ? "ok" : "error");
      } catch (err) {
        toast("Converge error: " + err.message, "error");
      } finally {
        setWorkbenchLifecycleBusy(false);
        await refreshWorkbenchHeaderAndStream();
      }
    };
    $("wb-up-btn").addEventListener("click", convergeActive);
    $("wb-overlay-up-btn").addEventListener("click", convergeActive);
    $("wb-stop-btn").addEventListener("click", async () => {
      const inst = state.activeInstance;
      if (!inst || state.workbenchBusy) return;
      setWorkbenchLifecycleBusy(true, "Stopping " + inst + "...", "Shutting down Android container cleanly");
      try {
        await api.callTool("xenoid_stop", { instance: inst });
        toast("Stopped " + inst, "ok");
      } catch (err) {
        toast("Stop failed: " + err.message, "error");
      } finally {
        setWorkbenchLifecycleBusy(false);
        await refreshWorkbenchHeaderAndStream();
      }
    });
    $("wb-status-btn").addEventListener("click", async () => {
      const inst = state.activeInstance;
      if (!inst) return;
      try {
        const st = await api.callTool("xenoid_status", { instance: inst });
        const rt = (st && st.runtime) || {};
        const meta = (st && st.instance) || {};
        renderKvGrid($("health-kv"), [
          ["Instance", meta.instanceName || inst],
          ["OK", String(Boolean(st && st.ok))],
          ["Runtime State", rt.state],
          ["Recommended Action", st && st.recommendedAction],
          ["ADB Target", meta.adbTarget],
          ["Daemon Port", meta.daemonPort],
          ["Drift Reasons", ((st && st.driftReasons) || []).join(", ") || "none"],
        ]);
        $("health-modal").classList.remove("hidden");
      } catch (err) { toast("Health check failed: " + err.message, "error"); }
    });
    $("wb-clone-btn").addEventListener("click", () => openInstanceModal(state.activeInstance || "", ""));
    $("wb-delete-btn").addEventListener("click", () => { if (state.activeInstance) handleDeleteInstance(state.activeInstance); });

    // Hardware buttons & live scrcpy-like screen interaction (WS uinput + HTTP fallback)
    const KEYCODES = {
      KEY_POWER: 116, KEY_VOLUMEUP: 115, KEY_VOLUMEDOWN: 114,
      KEY_BACK: 158, KEY_HOMEPAGE: 172, KEY_APPSELECT: 580,
      KEY_ENTER: 28, KEY_BACKSPACE: 14, KEY_TAB: 15, KEY_ESC: 1,
      KEY_UP: 103, KEY_DOWN: 108, KEY_LEFT: 105, KEY_RIGHT: 106,
      KEY_PAGEUP: 104, KEY_PAGEDOWN: 109,
    };
    const sendKeyInput = async (name) => {
      const inst = state.activeInstance;
      if (!inst || !name || !hasScope("control")) return;
      if (state.activeSession && state.activeSession.sendControl({ type: "key", name })) return;
      try {
        await api.callTool("xenoid_input", { instance: inst, op: "key", keyCode: KEYCODES[name] });
        if (state.activeSession) setTimeout(() => state.activeSession && state.activeSession.refreshFallbackNow(), 140);
      } catch (err) { toast("Key failed: " + err.message, "error"); }
    };
    const sendTextInput = async (text) => {
      const inst = state.activeInstance;
      if (!inst || !text || !hasScope("control")) return;
      if (state.activeSession && state.activeSession.sendControl({ type: "text", text })) return;
      try {
        await api.callTool("xenoid_input", { instance: inst, op: "text", text });
        if (state.activeSession) setTimeout(() => state.activeSession && state.activeSession.refreshFallbackNow(), 140);
      } catch (err) { toast("Text input failed: " + err.message, "error"); }
    };

    document.querySelectorAll("[data-keycode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        sendKeyInput(btn.getAttribute("data-keycode"));
      });
    });

    $("wb-screenshot-btn").addEventListener("click", async () => {
      const inst = state.activeInstance;
      if (!inst) return;
      try {
        const res = await fetch("/v1/instances/" + encodeURIComponent(inst) + "/screenshot?format=png", {
          headers: { "Authorization": "Bearer " + state.token },
        });
        if (!res.ok) throw new Error("http_" + res.status);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = inst + "-screenshot.png";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (err) { toast("Screenshot failed: " + err.message, "error"); }
    });

    const screenFrame = $("wb-screen-frame");
    const canvas = $("wb-canvas");
    const fallbackImg = $("wb-fallback-img");
    const touchOverlay = $("wb-touch-overlay");
    const drawTouchIndicator = (pt) => {
      if (!touchOverlay || !touchOverlay.getContext) return;
      const disp = physicalDisplayDims();
      if (touchOverlay.width !== disp.width || touchOverlay.height !== disp.height) {
        touchOverlay.width = disp.width;
        touchOverlay.height = disp.height;
      }
      const ctx = touchOverlay.getContext("2d");
      if (!ctx) return;
      ctx.clearRect(0, 0, touchOverlay.width, touchOverlay.height);
      if (!pt) return;
      const r = Math.max(18, Math.round(Math.min(disp.width, disp.height) * 0.022));
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, r, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(79, 140, 255, 0.28)";
      ctx.fill();
      ctx.lineWidth = Math.max(3, Math.round(r * 0.16));
      ctx.strokeStyle = "rgba(147, 197, 253, 0.9)";
      ctx.stroke();
    };

    const activeDisplayEl = () => (!canvas.classList.contains("hidden") ? canvas : fallbackImg);
    const activeDisplayDims = () => physicalDisplayDims();
    const pointerToDevice = (ev) => {
      const el = activeDisplayEl();
      const rect = el.getBoundingClientRect();
      const disp = physicalDisplayDims();
      return mapClientPointToDevice(ev.clientX, ev.clientY, rect, disp.width, disp.height);
    };

    let activeTouch = null;
    const isInteractiveSurface = (target) => target === canvas || target === fallbackImg;

    screenFrame.addEventListener("contextmenu", (ev) => {
      if (isInteractiveSurface(ev.target)) {
        ev.preventDefault();
      }
    });

    screenFrame.addEventListener("pointerdown", (ev) => {
      if (!hasScope("control") || !state.activeInstance || !isInteractiveSurface(ev.target)) return;
      ev.preventDefault();
      if (ev.button === 2) {
        sendKeyInput("KEY_BACK");
        return;
      }
      if (ev.button === 1) {
        sendKeyInput("KEY_HOMEPAGE");
        return;
      }
      if (ev.button !== 0) return;
      if (canvas && !canvas.classList.contains("hidden")) {
        canvas.focus({ preventScroll: true });
      }
      const pt = pointerToDevice(ev);
      const liveWs = Boolean(
        state.activeSession &&
        state.activeSession.sendControl({ type: "pointerDown", slot: 0, x: pt.x, y: pt.y, pressure: 50 })
      );
      activeTouch = {
        pointerId: ev.pointerId,
        liveWs,
        start: pt,
        lastSent: pt,
        pending: null,
        lastSentAt: nowMs(),
        t: nowMs(),
      };
      try { screenFrame.setPointerCapture(ev.pointerId); } catch (_e) {}
      canvas.classList.add("dragging");
      fallbackImg.classList.add("dragging");
      drawTouchIndicator(pt);
    });

    screenFrame.addEventListener("pointermove", (ev) => {
      if (!activeTouch || ev.pointerId !== activeTouch.pointerId) return;
      const pt = pointerToDevice(ev);
      drawTouchIndicator(pt);
      if (!activeTouch.liveWs) {
        activeTouch.pending = pt;
        return;
      }
      const now = nowMs();
      const dx = pt.x - activeTouch.lastSent.x;
      const dy = pt.y - activeTouch.lastSent.y;
      if (Math.hypot(dx, dy) < 2) return;
      if (now - activeTouch.lastSentAt >= 8) {
        if (state.activeSession && state.activeSession.sendControl({ type: "pointerMove", slot: 0, x: pt.x, y: pt.y, pressure: 50 })) {
          activeTouch.lastSent = pt;
          activeTouch.lastSentAt = now;
          activeTouch.pending = null;
        }
      } else {
        activeTouch.pending = pt;
      }
    });

    const finishActiveTouch = async (ev, cancelled) => {
      if (!activeTouch || (ev && ev.pointerId !== activeTouch.pointerId)) return;
      const touch = activeTouch;
      activeTouch = null;
      canvas.classList.remove("dragging");
      fallbackImg.classList.remove("dragging");
      drawTouchIndicator(null);
      try {
        if (ev && screenFrame.hasPointerCapture && screenFrame.hasPointerCapture(touch.pointerId)) {
          screenFrame.releasePointerCapture(touch.pointerId);
        }
      } catch (_e) {}

      const end = ev ? pointerToDevice(ev) : (touch.pending || touch.lastSent);
      if (touch.liveWs) {
        if (!cancelled && state.activeSession) {
          if (Math.hypot(end.x - touch.lastSent.x, end.y - touch.lastSent.y) >= 2) {
            state.activeSession.sendControl({ type: "pointerMove", slot: 0, x: end.x, y: end.y, pressure: 50 });
          }
          state.activeSession.sendControl({ type: "pointerUp", slot: 0 });
        } else if (state.activeSession) {
          state.activeSession.sendControl({ type: "pointerUp", slot: 0 });
        }
        return;
      }

      if (cancelled || !state.activeInstance) return;
      const dt = Math.max(50, Math.round(nowMs() - touch.t));
      const dist = Math.hypot(end.x - touch.start.x, end.y - touch.start.y);
      try {
        if (dist < 14) {
          if (dt >= 500) {
            await api.callTool("xenoid_input", { instance: state.activeInstance, op: "longpress", x: touch.start.x, y: touch.start.y, durationMs: Math.min(3000, dt) });
          } else {
            await api.callTool("xenoid_input", { instance: state.activeInstance, op: "tap", x: touch.start.x, y: touch.start.y });
          }
        } else {
          await api.callTool("xenoid_input", { instance: state.activeInstance, op: "swipe", x1: touch.start.x, y1: touch.start.y, x2: end.x, y2: end.y, durationMs: Math.min(2000, Math.max(100, dt)) });
        }
        if (state.activeSession) setTimeout(() => state.activeSession && state.activeSession.refreshFallbackNow(), 140);
      } catch (err) { toast("Input error: " + err.message, "error"); }
    };

    screenFrame.addEventListener("pointerup", (ev) => { finishActiveTouch(ev, false); });
    screenFrame.addEventListener("pointercancel", (ev) => { finishActiveTouch(ev, true); });
    screenFrame.addEventListener("lostpointercapture", (ev) => { finishActiveTouch(ev, true); });

    // Smooth mouse wheel / trackpad scrolling over live WebSocket
    let lastWheelSentAt = 0;
    screenFrame.addEventListener("wheel", (ev) => {
      if (!hasScope("control") || !state.activeInstance || !isInteractiveSurface(ev.target)) return;
      ev.preventDefault();
      const now = nowMs();
      if (now - lastWheelSentAt < 110) return;
      lastWheelSentAt = now;
      const disp = activeDisplayDims();
      const pt = pointerToDevice(ev);
      const stepY = Math.round(Math.max(-disp.height * 0.35, Math.min(disp.height * 0.35, -ev.deltaY * 2.4)));
      const stepX = Math.round(Math.max(-disp.width * 0.35, Math.min(disp.width * 0.35, -ev.deltaX * 2.4)));
      if (Math.abs(stepY) < 12 && Math.abs(stepX) < 12) return;
      const x1 = Math.max(20, Math.min(disp.width - 20, pt.x));
      const y1 = Math.max(20, Math.min(disp.height - 20, pt.y));
      const x2 = Math.max(0, Math.min(disp.width, x1 + stepX));
      const y2 = Math.max(0, Math.min(disp.height, y1 + stepY));
      if (state.activeSession && state.activeSession.sendControl({ type: "swipe", x1, y1, x2, y2, durationMs: 85 })) {
        return;
      }
      api.callTool("xenoid_input", { instance: state.activeInstance, op: "swipe", x1, y1, x2, y2, durationMs: 85 })
        .then(() => {
          if (state.activeSession) setTimeout(() => state.activeSession && state.activeSession.refreshFallbackNow(), 160);
        })
        .catch(() => {});
    }, { passive: false });

    // Direct keyboard & paste support when Android display canvas is focused
    const KEY_MAP = {
      Escape: "KEY_BACK",
      Enter: "KEY_ENTER",
      Backspace: "KEY_BACKSPACE",
      Tab: "KEY_TAB",
      ArrowUp: "KEY_UP",
      ArrowDown: "KEY_DOWN",
      ArrowLeft: "KEY_LEFT",
      ArrowRight: "KEY_RIGHT",
      Home: "KEY_HOMEPAGE",
      PageUp: "KEY_PAGEUP",
      PageDown: "KEY_PAGEDOWN",
    };
    canvas.addEventListener("keydown", (ev) => {
      if (!hasScope("control") || !state.activeInstance) return;
      if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
      const mapped = KEY_MAP[ev.key];
      if (mapped) {
        ev.preventDefault();
        sendKeyInput(mapped);
        return;
      }
      if (ev.key && ev.key.length === 1) {
        ev.preventDefault();
        sendTextInput(ev.key);
      }
    });
    canvas.addEventListener("paste", (ev) => {
      if (!hasScope("control") || !state.activeInstance) return;
      const text = ev.clipboardData && ev.clipboardData.getData("text");
      if (text) {
        ev.preventDefault();
        sendTextInput(text);
      }
    });

    $("wb-text-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const text = $("wb-text-input").value;
      if (!text || !state.activeInstance) return;
      await sendTextInput(text);
      $("wb-text-input").value = "";
    });

    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    });

    // Apps tab
    const dz = $("apk-dropzone");
    const fi = $("apk-file-input");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files[0]) uploadApk(e.dataTransfer.files[0]);
    });
    fi.addEventListener("change", () => { if (fi.files[0]) uploadApk(fi.files[0]); fi.value = ""; });
    $("apps-scope-select").addEventListener("change", loadApps);
    $("apps-search-input").addEventListener("input", loadApps);
    $("apps-refresh-btn").addEventListener("click", loadApps);

    // Identity & Network tab
    $("gnss-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const lat = Number($("gnss-lat").value);
      const lon = Number($("gnss-lon").value);
      try {
        await api.callTool("xenoid_location", { instance: state.activeInstance, op: "set_coords", latitude: lat, longitude: lon });
        toast("GNSS coordinates updated", "ok");
      } catch (err) { toast("GNSS error: " + err.message, "error"); }
    });
    $("device-refresh-btn").addEventListener("click", loadIdentityAndNetwork);
    $("device-regen-btn").addEventListener("click", async () => {
      if (!(await confirmAction("Regenerate Device Identity?", "Rotates Android ID, serial, IMEI, SIM, DRM, and Google identifiers in one soft reboot."))) return;
      try {
        toast("Regenerating device identity...");
        const res = await api.callTool("xenoid_device", { instance: state.activeInstance, op: "regenerate" });
        toast(res.ok ? "Identity regenerated" : "Regeneration failed: " + res.error, res.ok ? "ok" : "error");
        await refreshWorkbenchHeaderAndStream();
        await loadIdentityAndNetwork();
      } catch (err) { toast("Regeneration error: " + err.message, "error"); }
    });
    $("proxy-on-btn").addEventListener("click", async () => {
      try { await api.callTool("xenoid_proxy", { instance: state.activeInstance, op: "on" }); toast("Proxy enabled", "ok"); loadIdentityAndNetwork(); } catch (e) { toast(e.message, "error"); }
    });
    $("proxy-off-btn").addEventListener("click", async () => {
      try { await api.callTool("xenoid_proxy", { instance: state.activeInstance, op: "off" }); toast("Proxy disabled", "ok"); loadIdentityAndNetwork(); } catch (e) { toast(e.message, "error"); }
    });
    $("proxy-check-btn").addEventListener("click", async () => {
      try {
        const res = await api.callTool("xenoid_proxy", { instance: state.activeInstance, op: "status", check: true });
        toast(res.ok ? "Proxy verified" : "Proxy check failed: " + res.error, res.ok ? "ok" : "error");
        loadIdentityAndNetwork();
      } catch (e) { toast(e.message, "error"); }
    });
    $("proxy-clear-btn").addEventListener("click", async () => {
      if (!(await confirmAction("Clear Proxy Configuration?", "Disables and wipes the stored proxy configuration on this instance."))) return;
      try { await api.callTool("xenoid_proxy", { instance: state.activeInstance, op: "clear" }); toast("Proxy cleared", "ok"); loadIdentityAndNetwork(); } catch (e) { toast(e.message, "error"); }
    });
    $("proxy-import-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const source = $("proxy-source-input").value.trim();
      if (!source || !state.activeInstance) return;
      try {
        await api.restJson("POST", "/v1/instances/" + encodeURIComponent(state.activeInstance) + "/proxy-source", {
          source,
          enable: true,
          ipv6Allowed: $("proxy-ipv6-cb").checked,
          udpAllowed: $("proxy-udp-cb").checked,
          allowInsecureHttp: $("proxy-insecure-cb").checked,
        });
        $("proxy-source-input").value = "";
        toast("Proxy imported and applied", "ok");
        loadIdentityAndNetwork();
      } catch (err) { toast("Proxy import failed: " + err.message, "error"); }
    });
    $("proxy-node-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const node = $("proxy-node-select").value;
      if (!node) return;
      try {
        await api.callTool("xenoid_proxy", { instance: state.activeInstance, op: "select", node });
        toast("Selected node " + node, "ok");
        loadIdentityAndNetwork();
      } catch (err) { toast("Node switch failed: " + err.message, "error"); }
    });
    $("netem-apply-btn").addEventListener("click", async () => {
      const profile = $("netem-profile-select").value;
      try {
        await api.callTool("xenoid_network_shaping", { instance: state.activeInstance, op: "profile", profile });
        toast("Applied network profile: " + profile, "ok");
        loadIdentityAndNetwork();
      } catch (err) { toast("Network shaping failed: " + err.message, "error"); }
    });
    $("netem-clear-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_network_shaping", { instance: state.activeInstance, op: "clear" });
        toast("Network shaping cleared", "ok");
        loadIdentityAndNetwork();
      } catch (err) { toast("Clear shaping failed: " + err.message, "error"); }
    });

    // Camera tab
    $("camera-mode-select").addEventListener("change", async (ev) => {
      try { await api.callTool("xenoid_camera", { instance: state.activeInstance, op: "mode", mode: ev.target.value }); toast("Camera mode updated", "ok"); loadCamera(); } catch (e) { toast(e.message, "error"); }
    });
    $("camera-selftest-btn").addEventListener("click", async () => {
      try { toast("Running Camera2 self-test..."); const r = await api.callTool("xenoid_camera", { instance: state.activeInstance, op: "self_test" }); toast(r.ok ? "Camera self-test passed" : "Self-test failed", r.ok ? "ok" : "error"); loadCamera(); } catch (e) { toast(e.message, "error"); }
    });
    $("camera-clear-btn").addEventListener("click", async () => {
      if (!(await confirmAction("Clear Virtual Camera Media?", "Remove configured photo and video replay assets?"))) return;
      try { await api.callTool("xenoid_camera", { instance: state.activeInstance, op: "clear", kind: "all" }); toast("Camera media cleared", "ok"); loadCamera(); } catch (e) { toast(e.message, "error"); }
    });
    const bindCamUpload = (inputId, kind) => {
      $(inputId).addEventListener("change", async (ev) => {
        const f = ev.target.files[0];
        if (!f || !state.activeInstance) return;
        try {
          toast("Uploading " + kind + "...");
          await api.uploadBinary("/v1/instances/" + encodeURIComponent(state.activeInstance) + "/camera/" + kind, f);
          toast("Camera " + kind + " uploaded", "ok");
          loadCamera();
        } catch (e) { toast("Upload failed: " + e.message, "error"); }
        ev.target.value = "";
      });
    };
    bindCamUpload("camera-photo-input", "photo");
    bindCamUpload("camera-video-input", "video");

    // Automation tab
    $("auto-run-btn").addEventListener("click", async () => {
      const script = $("auto-script-input").value;
      if (!script.trim()) return;
      try {
        const res = await api.callTool("xenoid_automation_job", { instance: state.activeInstance, op: "start", name: "workbench.js", script });
        state.activeJobId = res.jobId || null;
        toast("Started job " + (state.activeJobId || "").slice(0, 8), "ok");
        loadAutomationJobs();
      } catch (err) { toast("Start job failed: " + err.message, "error"); }
    });
    $("auto-cancel-btn").addEventListener("click", async () => {
      if (!state.activeJobId) { toast("No active job", "warn"); return; }
      try {
        await api.callTool("xenoid_automation_job", { instance: state.activeInstance, op: "cancel", jobId: state.activeJobId });
        toast("Cancelled job", "ok");
        loadAutomationJobs();
      } catch (err) { toast("Cancel failed: " + err.message, "error"); }
    });

    // Snapshots tab
    $("snapshot-create-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const name = $("snapshot-name-input").value.trim();
      const description = $("snapshot-desc-input").value.trim();
      if (!name) return;
      try {
        toast("Creating snapshot " + name + "...");
        await api.callTool("xenoid_snapshot", { instance: state.activeInstance, op: "create", name, description });
        $("snapshot-name-input").value = "";
        $("snapshot-desc-input").value = "";
        toast("Snapshot created: " + name, "ok");
        loadSnapshots();
      } catch (err) { toast("Snapshot create failed: " + err.message, "error"); }
    });
    $("snapshot-refresh-btn").addEventListener("click", loadSnapshots);

    // Debug tab
    $("ui-dump-btn").addEventListener("click", loadUiTree);
    $("ui-overlay-clear-btn").addEventListener("click", () => {
      const overlay = $("wb-ui-overlay");
      if (overlay) {
        if (overlay.getContext) {
          const ctx = overlay.getContext("2d");
          if (ctx) ctx.clearRect(0, 0, overlay.width || 1, overlay.height || 1);
        }
        overlay.classList.add("hidden");
      }
    });
    $("logcat-refresh-btn").addEventListener("click", loadLogcat);
    $("logcat-poll-btn").addEventListener("click", () => {
      if (state.logcatTimer) {
        stopLogcatPoll();
      } else {
        loadLogcat();
        state.logcatTimer = setInterval(loadLogcat, 2500);
        $("logcat-poll-btn").textContent = "Poll: On";
      }
    });

    // Inspect tab
    $("frida-start-btn").addEventListener("click", async () => {
      try { await api.callTool("xenoid_frida", { instance: state.activeInstance, op: "start" }); toast("Frida started (stealth tainted)", "warn"); loadInspect(); } catch (e) { toast(e.message, "error"); }
    });
    $("frida-stop-btn").addEventListener("click", async () => {
      try { await api.callTool("xenoid_frida", { instance: state.activeInstance, op: "stop" }); toast("Frida stopped", "ok"); loadInspect(); } catch (e) { toast(e.message, "error"); }
    });
    $("inspect-cleanup-btn").addEventListener("click", runFullCleanup);

    $("pcap-start-btn").addEventListener("click", async () => {
      const bpf = ($("pcap-bpf-input").value || "").trim();
      try {
        await api.callTool("xenoid_capture", { instance: state.activeInstance, op: "start", ...(bpf ? { bpf } : {}) });
        toast("PCAP capture started", "ok");
        loadInspect();
      } catch (e) { toast("PCAP start failed: " + e.message, "error"); }
    });
    $("pcap-stop-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_capture", { instance: state.activeInstance, op: "stop" });
        toast("PCAP stopped and ready to download", "ok");
        loadInspect();
      } catch (e) { toast("PCAP stop failed: " + e.message, "error"); }
    });
    $("pcap-download-btn").addEventListener("click", async () => {
      const inst = state.activeInstance;
      if (!inst) return;
      try {
        const res = await fetch("/v1/instances/" + encodeURIComponent(inst) + "/capture/download", {
          headers: { "Authorization": "Bearer " + state.token },
        });
        if (!res.ok) throw new Error("http_" + res.status);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = inst + "-capture.pcap";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (e) { toast("PCAP download failed: " + e.message, "error"); }
    });
    $("pcap-purge-btn").addEventListener("click", async () => {
      if (!(await confirmAction("Purge Capture?", "Remove finalized capture file from the engine host?"))) return;
      try { await api.callTool("xenoid_capture", { instance: state.activeInstance, op: "purge" }); toast("Capture purged", "ok"); loadInspect(); } catch (e) { toast(e.message, "error"); }
    });

    $("ca-refresh-btn").addEventListener("click", loadInspect);
    $("ca-install-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pem = $("ca-pem-input").value.trim();
      if (!pem) return;
      try {
        await api.callTool("xenoid_inspect", { instance: state.activeInstance, op: "ca_install", certPem: pem });
        $("ca-pem-input").value = "";
        toast("System CA installed (stealth tainted)", "warn");
        loadInspect();
      } catch (e) { toast("CA install failed: " + e.message, "error"); }
    });
    $("ca-clear-btn").addEventListener("click", async () => {
      if (!(await confirmAction("Rollback All System CAs?", "Unmounts the reversible System CA overlay and restores stock trust store."))) return;
      try { await api.callTool("xenoid_inspect", { instance: state.activeInstance, op: "ca_clear", restart: true }); toast("System CAs rolled back", "ok"); loadInspect(); } catch (e) { toast(e.message, "error"); }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    let saved = "";
    try {
      saved = sessionStorage.getItem(SESSION_TOKEN_KEY) || "";
    } catch (_err) {}
    if (saved) {
      authenticate(saved).catch(() => {
        signOut();
      });
    }
  });
})();
