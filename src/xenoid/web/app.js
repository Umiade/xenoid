(function (globalScope) {
  "use strict";

  const MCP_PROTOCOL_VERSION = "2026-07-28";
  const SESSION_TOKEN_KEY = "xenoid.console.token";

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

  const QUALITY_PRESETS = Object.freeze({
    480: { maxSize: 480, fps: 30, bitrate: 1200000 },
    720: { maxSize: 720, fps: 60, bitrate: 2800000 },
    1080: { maxSize: 1080, fps: 60, bitrate: 4500000 },
    1440: { maxSize: 1440, fps: 60, bitrate: 7500000 },
  });

  const KEY_NAME_TO_CODE = Object.freeze({
    KEY_POWER: 116,
    KEY_VOLUMEUP: 115,
    KEY_VOLUMEDOWN: 114,
    KEY_BACK: 158,
    KEY_HOMEPAGE: 172,
    KEY_APPSELECT: 580,
    KEY_ENTER: 28,
    KEY_BACKSPACE: 14,
  });

  // ---------------------------------------------------------------------------
  // Pure protocol and helper routines (exported on globalScope.XenoidConsole)
  // ---------------------------------------------------------------------------

  function readUint64BE(view, offset) {
    if (typeof view.getBigUint64 === "function") {
      return Number(view.getBigUint64(offset, false));
    }
    const hi = view.getUint32(offset, false);
    const lo = view.getUint32(offset + 4, false);
    return hi * 4294967296 + lo;
  }

  function parseXndsHeader(input, offset) {
    const start = offset || 0;
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (bytes.byteLength - start < XNDS_HEADER_SIZE) {
      return null;
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset + start, XNDS_HEADER_SIZE);
    const magic = view.getUint32(0, false);
    if (magic !== XNDS_MAGIC) {
      throw new Error("xnds_bad_magic");
    }
    const frameType = view.getUint8(4);
    const flags = view.getUint8(5);
    const reserved = view.getUint16(6, false);
    const ptsUs = readUint64BE(view, 8);
    const payloadLen = view.getUint32(16, false);
    if (payloadLen > XNDS_MAX_PAYLOAD) {
      throw new Error("xnds_payload_too_large");
    }
    return {
      magic,
      frameType,
      flags,
      reserved,
      ptsUs,
      payloadLen,
    };
  }

  function parseXndsFrames(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const frames = [];
    let offset = 0;
    while (offset + XNDS_HEADER_SIZE <= bytes.byteLength) {
      const header = parseXndsHeader(bytes, offset);
      if (!header) {
        break;
      }
      const frameEnd = offset + XNDS_HEADER_SIZE + header.payloadLen;
      if (frameEnd > bytes.byteLength) {
        break;
      }
      const payload = bytes.slice(offset + XNDS_HEADER_SIZE, frameEnd);
      frames.push({
        frameType: header.frameType,
        flags: header.flags,
        reserved: header.reserved,
        ptsUs: header.ptsUs,
        payloadLen: header.payloadLen,
        payload,
      });
      offset = frameEnd;
    }
    const remainder = offset < bytes.byteLength ? bytes.slice(offset) : new Uint8Array(0);
    return { frames, remainder };
  }

  function parseDisplayInfoPayload(payload) {
    const bytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
    if (bytes.byteLength >= 2 && bytes[0] === 0x7b) {
      try {
        const text = new TextDecoder("utf-8").decode(bytes);
        const obj = JSON.parse(text);
        if (obj && typeof obj.width === "number" && typeof obj.height === "number") {
          return {
            width: Math.max(1, Math.trunc(obj.width)),
            height: Math.max(1, Math.trunc(obj.height)),
            rotation: typeof obj.rotation === "number" ? Math.trunc(obj.rotation) : 0,
          };
        }
      } catch (_err) {
        return null;
      }
    }
    if (bytes.byteLength < 12) {
      return null;
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const width = view.getUint32(0, false);
    const height = view.getUint32(4, false);
    const rotation = view.getUint32(8, false);
    if (width === 0 || height === 0) {
      return null;
    }
    return { width, height, rotation };
  }

  function findAnnexBNalUnits(bytes) {
    const units = [];
    const len = bytes.byteLength;
    let i = 0;
    let nalStart = -1;
    while (i + 2 < len) {
      let scLen = 0;
      if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 1) {
        scLen = 3;
      } else if (
        i + 3 < len &&
        bytes[i] === 0 &&
        bytes[i + 1] === 0 &&
        bytes[i + 2] === 0 &&
        bytes[i + 3] === 1
      ) {
        scLen = 4;
      }
      if (scLen > 0) {
        if (nalStart >= 0 && i > nalStart) {
          units.push(bytes.subarray(nalStart, i));
        }
        nalStart = i + scLen;
        i += scLen;
      } else {
        i += 1;
      }
    }
    if (nalStart >= 0 && nalStart < len) {
      units.push(bytes.subarray(nalStart, len));
    }
    return units;
  }

  function hexByte(value) {
    return (value & 0xff).toString(16).padStart(2, "0");
  }

  function extractAvcCodecFromAnnexB(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const units = findAnnexBNalUnits(bytes);
    for (let i = 0; i < units.length; i += 1) {
      const nal = units[i];
      if (nal.byteLength >= 4 && (nal[0] & 0x1f) === 7) {
        return "avc1." + hexByte(nal[1]) + hexByte(nal[2]) + hexByte(nal[3]);
      }
    }
    return "avc1.42e01f";
  }

  function concatAnnexBConfigAndFrame(configBytes, frameBytes) {
    const frame = frameBytes instanceof Uint8Array ? frameBytes : new Uint8Array(frameBytes);
    if (!configBytes || configBytes.byteLength === 0) {
      return frame;
    }
    const existingUnits = findAnnexBNalUnits(frame);
    for (let i = 0; i < existingUnits.length; i += 1) {
      if (existingUnits[i].byteLength > 0 && (existingUnits[i][0] & 0x1f) === 7) {
        return frame;
      }
    }
    const cfg = configBytes instanceof Uint8Array ? configBytes : new Uint8Array(configBytes);
    const merged = new Uint8Array(cfg.byteLength + frame.byteLength);
    merged.set(cfg, 0);
    merged.set(frame, cfg.byteLength);
    return merged;
  }

  function clamp01(value) {
    if (!Number.isFinite(value)) {
      return 0;
    }
    if (value < 0) {
      return 0;
    }
    if (value > 1) {
      return 1;
    }
    return value;
  }

  function normalizePointerCoords(x, y, width, height) {
    const w = Math.max(1, Number(width) || 1);
    const h = Math.max(1, Number(height) || 1);
    return {
      xNorm: clamp01(x / w),
      yNorm: clamp01(y / h),
    };
  }

  function denormalizePointerCoords(xNorm, yNorm, width, height) {
    const w = Math.max(1, Number(width) || 1);
    const h = Math.max(1, Number(height) || 1);
    return {
      x: Math.round(clamp01(xNorm) * w),
      y: Math.round(clamp01(yNorm) * h),
    };
  }

  function hitTestUiNode(root, x, y) {
    if (!root || typeof root !== "object") {
      return null;
    }
    let best = null;
    let bestArea = Infinity;
    let bestDepth = -1;

    function visit(node, depth) {
      if (!node || typeof node !== "object") {
        return;
      }
      const b = node.bounds;
      if (Array.isArray(b) && b.length === 4) {
        const l = Number(b[0]);
        const t = Number(b[1]);
        const r = Number(b[2]);
        const bot = Number(b[3]);
        if (x >= l && x <= r && y >= t && y <= bot) {
          const area = Math.max(1, (r - l) * (bot - t));
          if (area < bestArea || (area === bestArea && depth > bestDepth)) {
            best = node;
            bestArea = area;
            bestDepth = depth;
          }
        }
      }
      if (Array.isArray(node.children)) {
        for (let i = 0; i < node.children.length; i += 1) {
          visit(node.children[i], depth + 1);
        }
      }
    }

    visit(root, 0);
    return best;
  }

  function buildUiSelector(node) {
    if (!node || typeof node !== "object") {
      return null;
    }
    const selector = {};
    if (typeof node.id === "string" && node.id.trim()) {
      selector.id = node.id.trim();
    } else if (typeof node.desc === "string" && node.desc.trim()) {
      selector.desc = node.desc.trim();
    } else if (typeof node.text === "string" && node.text.trim()) {
      selector.text = node.text.trim();
    } else if (typeof node.class === "string" && node.class.trim()) {
      selector.className = node.class.trim();
    }
    if (Object.keys(selector).length === 0) {
      return null;
    }
    return selector;
  }

  function generateAutomationScript(steps) {
    const list = Array.isArray(steps) ? steps : [];
    const lines = [
      "export default async function task(xenoid, ui, device) {",
    ];
    for (let i = 0; i < list.length; i += 1) {
      const step = list[i];
      if (!step || typeof step !== "object") {
        continue;
      }
      if (step.type === "tap") {
        lines.push("  await xenoid.tap(" + Math.round(step.x) + ", " + Math.round(step.y) + ");");
      } else if (step.type === "swipe") {
        const dur = Math.max(50, Math.round(step.durationMs || 300));
        lines.push(
          "  await xenoid.swipe(" +
            Math.round(step.x1) +
            ", " +
            Math.round(step.y1) +
            ", " +
            Math.round(step.x2) +
            ", " +
            Math.round(step.y2) +
            ", " +
            dur +
            ");"
        );
      } else if (step.type === "ui.tap" && step.selector) {
        lines.push("  await ui.tap(" + JSON.stringify(step.selector) + ");");
      } else if (step.type === "ui.waitFor" && step.selector) {
        lines.push(
          "  await ui.waitFor(" +
            JSON.stringify(step.selector) +
            ", " +
            Math.max(500, Math.round(step.timeoutMs || 10000)) +
            ");"
        );
      } else if (step.type === "text") {
        if (step.selector) {
          lines.push(
            "  await ui.inputText(" +
              JSON.stringify(step.selector) +
              ", " +
              JSON.stringify(String(step.text || "")) +
              ");"
          );
        } else {
          lines.push("  await device.text(" + JSON.stringify(String(step.text || "")) + ");");
        }
      } else if (step.type === "key") {
        lines.push("  await device.key(" + JSON.stringify(String(step.name || "KEY_BACK")) + ");");
      } else if (step.type === "sleep") {
        lines.push("  await xenoid.sleep(" + Math.max(50, Math.round(step.ms || 1000)) + ");");
      }
    }
    lines.push("  return { ok: true };");
    lines.push("}");
    return lines.join("\n") + "\n";
  }

  function inferScopesFromTools(toolList, meta) {
    const scopes = new Set();
    if (meta && Array.isArray(meta.scopes)) {
      for (let i = 0; i < meta.scopes.length; i += 1) {
        const item = String(meta.scopes[i] || "").trim().toLowerCase();
        if (item) {
          scopes.add(item);
        }
      }
    }
    const names = new Set();
    if (Array.isArray(toolList)) {
      for (let i = 0; i < toolList.length; i += 1) {
        const entry = toolList[i];
        if (entry && typeof entry.name === "string") {
          names.add(entry.name);
        }
      }
    }
    if (names.size > 0) {
      scopes.add("read");
    }
    const controlMarkers = [
      "xenoid_up",
      "xenoid_stop",
      "xenoid_input_tap",
      "xenoid_location_set",
      "xenoid_proxy_on",
      "xenoid_proxy_check",
      "xenoid_snapshot_create",
      "xenoid_fleet_run",
    ];
    for (let i = 0; i < controlMarkers.length; i += 1) {
      if (names.has(controlMarkers[i])) {
        scopes.add("control");
        break;
      }
    }
    const inspectMarkers = [
      "xenoid_frida_start",
      "xenoid_frida_stop",
      "xenoid_inspect_status",
      "xenoid_inspect_cleanup",
      "xenoid_capture_start",
      "xenoid_capture_stop",
    ];
    for (let i = 0; i < inspectMarkers.length; i += 1) {
      if (names.has(inspectMarkers[i])) {
        scopes.add("inspect");
        break;
      }
    }
    if (names.has("xenoid_root_exec")) {
      scopes.add("root");
    }
    const adminMarkers = [
      "xenoid_instance_create",
      "xenoid_instance_delete",
      "xenoid_instance_clone",
    ];
    for (let i = 0; i < adminMarkers.length; i += 1) {
      if (names.has(adminMarkers[i])) {
        scopes.add("admin");
        scopes.add("control");
        scopes.add("read");
        break;
      }
    }
    if (scopes.has("admin")) {
      scopes.add("control");
      scopes.add("read");
    }
    return Array.from(scopes).sort();
  }

  class XndsFrameAccumulator {
    constructor() {
      this._buffer = new Uint8Array(0);
    }

    push(chunk) {
      const incoming = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      if (incoming.byteLength === 0) {
        return [];
      }
      let combined;
      if (this._buffer.byteLength === 0) {
        combined = incoming;
      } else {
        combined = new Uint8Array(this._buffer.byteLength + incoming.byteLength);
        combined.set(this._buffer, 0);
        combined.set(incoming, this._buffer.byteLength);
      }
      const parsed = parseXndsFrames(combined);
      this._buffer = parsed.remainder;
      return parsed.frames;
    }

    reset() {
      this._buffer = new Uint8Array(0);
    }
  }

  const WALL_FALLBACK_MIN_DISPATCH_MS = 300;
  const WALL_FALLBACK_MAX_DISPATCH_MS = 2000;
  const WALL_FALLBACK_TILE_INTERVAL_MS = 2000;
  const WALL_FALLBACK_MAX_INFLIGHT = 2;
  const WALL_FALLBACK_BUDGET_SHARE = 0.35;

  function computeWallDispatchMs(requestsPerMinute) {
    if (typeof requestsPerMinute !== "number" || !Number.isFinite(requestsPerMinute) || requestsPerMinute <= 0) {
      return WALL_FALLBACK_MIN_DISPATCH_MS;
    }
    const targetWallRpm = Math.max(6, Math.floor(requestsPerMinute * WALL_FALLBACK_BUDGET_SHARE));
    return Math.max(WALL_FALLBACK_MIN_DISPATCH_MS, Math.ceil(60000 / targetWallRpm));
  }

  function computeWorkbenchFallbackMs(requestsPerMinute) {
    if (typeof requestsPerMinute !== "number" || !Number.isFinite(requestsPerMinute) || requestsPerMinute <= 0) {
      return 1000;
    }
    const targetRpm = Math.max(6, Math.floor(requestsPerMinute * 0.45));
    return Math.max(1000, Math.ceil(60000 / targetRpm));
  }

  class WallFallbackScheduler {
    constructor(options) {
      const opts = options || {};
      const initialBase =
        typeof opts.requestsPerMinute === "number"
          ? computeWallDispatchMs(opts.requestsPerMinute)
          : Math.max(50, opts.minDispatchMs || WALL_FALLBACK_MIN_DISPATCH_MS);
      this.baseDispatchMs = initialBase;
      this.maxDispatchMs = Math.max(
        this.baseDispatchMs * 4,
        opts.maxDispatchMs || WALL_FALLBACK_MAX_DISPATCH_MS
      );
      this.tileIntervalMs = Math.max(200, opts.tileIntervalMs || WALL_FALLBACK_TILE_INTERVAL_MS);
      this.maxInFlight = Math.max(1, opts.maxInFlight || WALL_FALLBACK_MAX_INFLIGHT);
      this.nowFn = opts.nowFn || (() => Date.now());
      this.isHiddenFn = opts.isHiddenFn || (() => typeof document !== "undefined" && Boolean(document.hidden));
      this._effectiveDispatchMs = this.baseDispatchMs;
      this._entries = new Map();
      this._order = [];
      this._cursor = 0;
      this._inFlight = 0;
      this._lastDispatchAt = 0;
      this._pausedUntil = 0;
      this._backoffMs = 1000;
      this._consecutiveOk = 0;
      this._timer = null;
    }

    configureBudget(requestsPerMinute) {
      if (typeof requestsPerMinute !== "number" || !Number.isFinite(requestsPerMinute) || requestsPerMinute <= 0) {
        return;
      }
      const nextBase = computeWallDispatchMs(requestsPerMinute);
      const wasBackedOff = this._effectiveDispatchMs > this.baseDispatchMs;
      this.baseDispatchMs = nextBase;
      this.maxDispatchMs = Math.max(WALL_FALLBACK_MAX_DISPATCH_MS, nextBase * 4);
      if (wasBackedOff) {
        this._effectiveDispatchMs = Math.min(this.maxDispatchMs, Math.max(this._effectiveDispatchMs, nextBase));
      } else {
        this._effectiveDispatchMs = nextBase;
      }
      if (this._order.length > 0) {
        this._schedule();
      }
    }

    register(id, task) {
      const key = String(id);
      if (this._entries.has(key)) {
        this._entries.get(key).task = task;
      } else {
        this._entries.set(key, { id: key, task, lastStartedAt: 0, inFlight: false });
        this._order.push(key);
      }
      this._schedule();
    }

    unregister(id) {
      const key = String(id);
      if (!this._entries.delete(key)) {
        return;
      }
      const idx = this._order.indexOf(key);
      if (idx >= 0) {
        this._order.splice(idx, 1);
        if (this._cursor > idx) {
          this._cursor -= 1;
        }
        if (this._cursor >= this._order.length) {
          this._cursor = 0;
        }
      }
      if (this._order.length === 0) {
        this._clearTimer();
      }
    }

    clear() {
      this._entries.clear();
      this._order = [];
      this._cursor = 0;
      this._clearTimer();
    }

    resume() {
      if (this._order.length > 0) {
        this._schedule();
      }
    }

    _clearTimer() {
      if (this._timer !== null) {
        clearTimeout(this._timer);
        this._timer = null;
      }
    }

    _onRateLimited(retryAfterSeconds) {
      const now = this.nowFn();
      const retryMs =
        typeof retryAfterSeconds === "number" && Number.isFinite(retryAfterSeconds) && retryAfterSeconds > 0
          ? Math.ceil(retryAfterSeconds * 1000)
          : 0;
      const pauseMs = Math.min(15000, Math.max(retryMs, this._backoffMs));
      this._pausedUntil = Math.max(this._pausedUntil, now + pauseMs);
      this._backoffMs = Math.min(15000, this._backoffMs * 2);
      this._effectiveDispatchMs = Math.min(this.maxDispatchMs, this._effectiveDispatchMs * 2);
      this._consecutiveOk = 0;
    }

    _onSuccess() {
      this._consecutiveOk += 1;
      if (this._consecutiveOk >= 8) {
        this._consecutiveOk = 0;
        this._backoffMs = Math.max(1000, Math.floor(this._backoffMs / 2));
        if (this._effectiveDispatchMs > this.baseDispatchMs) {
          this._effectiveDispatchMs = Math.max(
            this.baseDispatchMs,
            Math.floor(this._effectiveDispatchMs * 0.75)
          );
        }
      }
    }

    _nextDelayMs(now) {
      if (this._order.length === 0) {
        return null;
      }
      if (this.isHiddenFn()) {
        return Math.max(1000, this.tileIntervalMs);
      }
      if (now < this._pausedUntil) {
        return this._pausedUntil - now;
      }
      if (this._inFlight >= this.maxInFlight) {
        return null;
      }
      const dispatchWait =
        this._lastDispatchAt > 0
          ? Math.max(0, this._lastDispatchAt + this._effectiveDispatchMs - now)
          : 0;
      let minTileWait = Infinity;
      for (let i = 0; i < this._order.length; i += 1) {
        const entry = this._entries.get(this._order[i]);
        if (!entry || entry.inFlight) {
          continue;
        }
        const wait =
          entry.lastStartedAt > 0
            ? Math.max(0, entry.lastStartedAt + this.tileIntervalMs - now)
            : 0;
        if (wait < minTileWait) {
          minTileWait = wait;
        }
      }
      if (!Number.isFinite(minTileWait)) {
        return null;
      }
      return Math.max(dispatchWait, minTileWait);
    }

    _pickDueEntry(now) {
      const count = this._order.length;
      for (let step = 0; step < count; step += 1) {
        const idx = (this._cursor + step) % count;
        const key = this._order[idx];
        const entry = this._entries.get(key);
        if (!entry || entry.inFlight) {
          continue;
        }
        if (entry.lastStartedAt === 0 || now - entry.lastStartedAt >= this.tileIntervalMs) {
          this._cursor = (idx + 1) % count;
          return entry;
        }
      }
      return null;
    }

    _schedule() {
      this._clearTimer();
      if (this._order.length === 0) {
        return;
      }
      const delay = this._nextDelayMs(this.nowFn());
      if (delay === null) {
        return;
      }
      this._timer = setTimeout(() => {
        this._timer = null;
        this._tick();
      }, delay);
    }

    _tick() {
      if (this._order.length === 0) {
        return;
      }
      const now = this.nowFn();
      if (this.isHiddenFn() || now < this._pausedUntil || this._inFlight >= this.maxInFlight) {
        this._schedule();
        return;
      }
      if (this._lastDispatchAt > 0 && now - this._lastDispatchAt < this._effectiveDispatchMs) {
        this._schedule();
        return;
      }
      const entry = this._pickDueEntry(now);
      if (!entry) {
        this._schedule();
        return;
      }
      entry.inFlight = true;
      entry.lastStartedAt = now;
      this._lastDispatchAt = now;
      this._inFlight += 1;
      Promise.resolve()
        .then(() => entry.task())
        .then(
          () => {
            this._onSuccess();
          },
          (err) => {
            if (err && err.status === 429) {
              this._onRateLimited(err.retryAfterSeconds);
            }
          }
        )
        .finally(() => {
          entry.inFlight = false;
          this._inFlight = Math.max(0, this._inFlight - 1);
          this._schedule();
        });
      this._schedule();
    }
  }

  function extractFleetTelemetryMeta(row, prevMeta) {
    const meta = Object.assign({}, prevMeta || {});
    if (!row || typeof row !== "object") {
      return meta;
    }
    const res = row.result && typeof row.result === "object" ? row.result : row;
    if (res && typeof res === "object") {
      const rt = res.runtime && typeof res.runtime === "object" ? res.runtime : {};
      if (typeof rt.state === "string" && rt.state) {
        meta.convergenceState = rt.state;
      } else if (typeof res.running === "boolean") {
        meta.convergenceState = res.running ? "running" : "stopped";
      } else if (typeof res.ok === "boolean") {
        meta.convergenceState = res.ok ? "ready" : "drift";
      }
      if (typeof res.batteryPct === "number") {
        meta.batteryPct = res.batteryPct;
      }
      if (typeof res.foregroundPackage === "string") {
        meta.foregroundPackage = res.foregroundPackage;
      }
      const loc = res.location && typeof res.location === "object" ? res.location : null;
      if (loc) {
        const host = loc.host && typeof loc.host === "object" ? loc.host : null;
        const country =
          (typeof loc.country === "string" && loc.country) ||
          (host && (host.activeCountry || host.desiredCountry)) ||
          "";
        if (country) {
          meta.country = country;
        }
      }
      const px = res.proxy && typeof res.proxy === "object" ? res.proxy : null;
      if (px) {
        if (px.enabled === false || px.enabled === null) {
          meta.proxyHealthy = null;
        } else if (typeof px.healthy === "boolean") {
          meta.proxyHealthy = px.healthy;
        } else if (typeof px.state === "string") {
          meta.proxyHealthy = px.state === "matching";
        } else if (typeof px.ok === "boolean") {
          meta.proxyHealthy = Boolean(px.ok && px.healthy !== false);
        }
      }
    }
    return meta;
  }

  function canUpdateWallInPlace(renderedNames, nextPageNames) {
    if (!Array.isArray(renderedNames) || !Array.isArray(nextPageNames)) {
      return false;
    }
    if (renderedNames.length === 0 || renderedNames.length !== nextPageNames.length) {
      return false;
    }
    for (let i = 0; i < renderedNames.length; i += 1) {
      if (renderedNames[i] !== nextPageNames[i]) {
        return false;
      }
    }
    return true;
  }
  class WallStreamStarter {
    constructor(maxConcurrency, handshakeTimeoutMs) {
      this._maxConcurrency = Math.max(1, maxConcurrency || 4);
      this._handshakeTimeoutMs = Math.max(100, handshakeTimeoutMs || 2000);
      this._pending = [];
      this._pendingSet = new Set();
      this._inFlight = new Map();
    }

    prune(keepInstanceNames) {
      const keep = keepInstanceNames instanceof Set ? keepInstanceNames : new Set();
      this._pending = this._pending.filter((stream) => {
        const retain = Boolean(stream && !stream._closed && keep.has(stream.instance));
        if (!retain) {
          this._pendingSet.delete(stream);
        }
        return retain;
      });
      Array.from(this._inFlight.entries()).forEach(([stream, entry]) => {
        if (!stream || stream._closed || !keep.has(stream.instance)) {
          entry.detach();
        }
      });
    }

    sync(desiredStreams) {
      const list = Array.isArray(desiredStreams) ? desiredStreams : [];
      const desiredSet = new Set(list);
      Array.from(this._inFlight.entries()).forEach(([stream, entry]) => {
        if (!desiredSet.has(stream) || stream._closed) {
          entry.detach();
        }
      });
      this._pending = [];
      this._pendingSet.clear();
      for (let i = 0; i < list.length; i += 1) {
        const stream = list[i];
        if (!stream || stream._closed || stream._started || this._inFlight.has(stream)) {
          continue;
        }
        if (!this._pendingSet.has(stream)) {
          this._pendingSet.add(stream);
          this._pending.push(stream);
        }
      }
      this._pump();
    }

    clear() {
      this._pending = [];
      this._pendingSet.clear();
      Array.from(this._inFlight.values()).forEach((entry) => entry.detach());
      this._inFlight.clear();
    }

    _pump() {
      while (this._inFlight.size < this._maxConcurrency && this._pending.length > 0) {
        const stream = this._pending.shift();
        this._pendingSet.delete(stream);
        if (!stream || stream._closed || stream._started || this._inFlight.has(stream)) {
          continue;
        }
        let released = false;
        const entry = {
          timer: null,
          detach: () => {
            if (released) {
              return;
            }
            released = true;
            if (entry.timer !== null) {
              clearTimeout(entry.timer);
              entry.timer = null;
            }
            this._inFlight.delete(stream);
            if (stream.onHandshakeSettled === release) {
              stream.onHandshakeSettled = null;
            }
          },
        };
        const release = () => {
          if (released) {
            return;
          }
          entry.detach();
          this._pump();
        };
        this._inFlight.set(stream, entry);
        stream.onHandshakeSettled = release;
        entry.timer = setTimeout(release, this._handshakeTimeoutMs);
        stream.start();
      }
    }
  }


  globalScope.XenoidConsole = Object.freeze({
    MCP_PROTOCOL_VERSION,
    SESSION_TOKEN_KEY,
    XNDS_HEADER_SIZE,
    XNDS_MAGIC,
    XNDS_MAX_PAYLOAD,
    XNDS_FRAME,
    KEY_NAME_TO_CODE,
    WALL_FALLBACK_MIN_DISPATCH_MS,
    WALL_FALLBACK_MAX_DISPATCH_MS,
    WALL_FALLBACK_TILE_INTERVAL_MS,
    WALL_FALLBACK_MAX_INFLIGHT,
    WALL_FALLBACK_BUDGET_SHARE,
    computeWallDispatchMs,
    computeWorkbenchFallbackMs,
    extractFleetTelemetryMeta,
    canUpdateWallInPlace,
    parseXndsHeader,
    parseXndsFrames,
    parseDisplayInfoPayload,
    findAnnexBNalUnits,
    extractAvcCodecFromAnnexB,
    concatAnnexBConfigAndFrame,
    normalizePointerCoords,
    denormalizePointerCoords,
    hitTestUiNode,
    buildUiSelector,
    generateAutomationScript,
    inferScopesFromTools,
    XndsFrameAccumulator,
    WallFallbackScheduler,
    WallStreamStarter,
  });

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  // ---------------------------------------------------------------------------
  // API Client (REST + MCP JSON-RPC + Binary XHR upload)
  // ---------------------------------------------------------------------------

  let rpcSeq = 1;

  class ConsoleApiClient {
    constructor(onUnauthorized) {
      this._token = "";
      this._onUnauthorized = onUnauthorized;
    }

    setToken(token) {
      this._token = String(token || "").trim();
    }

    getToken() {
      return this._token;
    }

    clearToken() {
      this._token = "";
    }

    async restJson(method, path, bodyObj) {
      const headers = {
        Authorization: "Bearer " + this._token,
        Accept: "application/json",
      };
      const init = {
        method,
        headers,
        credentials: "same-origin",
      };
      if (bodyObj !== undefined) {
        headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(bodyObj);
      }
      const resp = await fetch(path, init);
      if (resp.status === 401) {
        if (typeof this._onUnauthorized === "function") {
          this._onUnauthorized();
        }
        throw new Error("unauthorized");
      }
      let data = null;
      const text = await resp.text();
      if (text) {
        try {
          data = JSON.parse(text);
        } catch (_err) {
          data = { ok: false, error: "invalid_json_response" };
        }
      }
      if (!resp.ok) {
        const errCode =
          (data && (data.error && (data.error.message || data.error))) ||
          "http_" + resp.status;
        const err = new Error(String(errCode));
        err.status = resp.status;
        err.payload = data;
        throw err;
      }
      return data;
    }

    async restBlob(path) {
      const resp = await fetch(path, {
        method: "GET",
        headers: {
          Authorization: "Bearer " + this._token,
        },
        credentials: "same-origin",
      });
      if (resp.status === 401) {
        if (typeof this._onUnauthorized === "function") {
          this._onUnauthorized();
        }
        throw new Error("unauthorized");
      }
      if (!resp.ok) {
        const err = new Error("http_" + resp.status);
        err.status = resp.status;
        const retryHeader = resp.headers && resp.headers.get("Retry-After");
        if (retryHeader) {
          const parsedRetry = Number.parseFloat(retryHeader);
          if (Number.isFinite(parsedRetry) && parsedRetry > 0) {
            err.retryAfterSeconds = parsedRetry;
          }
        }
        throw err;
      }
      return {
        blob: await resp.blob(),
        contentType: resp.headers.get("Content-Type") || "application/octet-stream",
      };
    }

    uploadBinary(path, file, onProgress) {
      const token = this._token;
      const onUnauthorized = this._onUnauthorized;
      return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", path, true);
        xhr.setRequestHeader("Authorization", "Bearer " + token);
        xhr.setRequestHeader("Content-Type", "application/octet-stream");
        xhr.upload.onprogress = function (ev) {
          if (ev.lengthComputable && typeof onProgress === "function") {
            const pct = Math.min(100, Math.round((ev.loaded / Math.max(1, ev.total)) * 100));
            onProgress(pct);
          }
        };
        xhr.onload = function () {
          if (xhr.status === 401) {
            if (typeof onUnauthorized === "function") {
              onUnauthorized();
            }
            reject(new Error("unauthorized"));
            return;
          }
          let parsed = null;
          try {
            parsed = xhr.responseText ? JSON.parse(xhr.responseText) : {};
          } catch (_err) {
            parsed = { ok: false, error: "invalid_json_response" };
          }
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(parsed);
          } else {
            const code =
              (parsed && (parsed.error && (parsed.error.message || parsed.error))) ||
              "http_" + xhr.status;
            reject(new Error(String(code)));
          }
        };
        xhr.onerror = function () {
          reject(new Error("upload_network_error"));
        };
        xhr.send(file);
      });
    }

    async mcp(method, params) {
      const id = rpcSeq;
      rpcSeq += 1;
      const bodyParams = Object.assign({}, params || {}, {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
          "io.modelcontextprotocol/clientCapabilities": {},
          "io.modelcontextprotocol/clientInfo": {
            name: "xenoid-web-console",
            version: "1.0.0",
          },
        },
      });
      const headers = {
        Authorization: "Bearer " + this._token,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": method,
      };
      if (method === "tools/call" && params && typeof params.name === "string") {
        headers["Mcp-Name"] = params.name;
        if (
          params.arguments &&
          typeof params.arguments === "object" &&
          typeof params.arguments.instance === "string"
        ) {
          headers["Mcp-Param-Instance"] = params.arguments.instance;
        }
      }
      const resp = await fetch("/mcp", {
        method: "POST",
        headers,
        credentials: "same-origin",
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          params: bodyParams,
        }),
      });
      if (resp.status === 401) {
        if (typeof this._onUnauthorized === "function") {
          this._onUnauthorized();
        }
        throw new Error("unauthorized");
      }
      const data = await resp.json();
      if (data && data.error) {
        const msg = data.error.message || "mcp_error";
        const err = new Error(String(msg));
        err.code = data.error.code;
        err.data = data.error.data;
        throw err;
      }
      return data ? data.result : null;
    }

    async callTool(name, args) {
      const result = await this.mcp("tools/call", {
        name,
        arguments: args || {},
      });
      if (result && Array.isArray(result.content) && result.content.length > 0) {
        const first = result.content[0];
        if (first && typeof first.text === "string") {
          try {
            return JSON.parse(first.text);
          } catch (_err) {
            return { ok: !result.isError, text: first.text };
          }
        }
      }
      return result || { ok: false, error: "empty_tool_result" };
    }
  }

  // ---------------------------------------------------------------------------
  // Live Stream Session (WebCodecs H.264 + Opus Audio + JPEG Fallback)
  // ---------------------------------------------------------------------------

  class DeviceStreamSession {
    constructor(options) {
      this.instance = options.instance;
      this.canvas = options.canvas;
      this.ctx = this.canvas.getContext("2d");
      this.api = options.api;
      this.mode = options.mode || "workbench"; // "wall" | "workbench"
      this.config = Object.assign(
        {
          maxSize: this.mode === "wall" ? 480 : 720,
          fps: this.mode === "wall" ? 10 : 60,
          bitrate: this.mode === "wall" ? 800000 : 2800000,
          audio: false,
        },
        options.config || {}
      );
      this.onStateChange = options.onStateChange || function () {};
      this.onDisplayInfo = options.onDisplayInfo || function () {};
      this.onFps = options.onFps || function () {};
      this.onPolicyReject = options.onPolicyReject || function () {};
      this.onHandshakeSettled = options.onHandshakeSettled || null;
      this.fallbackScheduler = options.fallbackScheduler || null;
      this.getFallbackIntervalMs =
        options.getFallbackIntervalMs || (() => 1000);
      this._handshakeSettled = false;
      this._fallbackKey = "wall:" + this.instance;
      this._fallbackBackoffMs = 1000;

      this.displayWidth = 1440;
      this.displayHeight = 3120;
      this.rotation = 0;

      this._ws = null;
      this._started = false;
      this._closed = false;
      this._accumulator = new XndsFrameAccumulator();
      this._videoDecoder = null;
      this._audioDecoder = null;
      this._audioCtx = null;
      this._nextAudioTime = 0;
      this._avcConfig = null;
      this._configuredCodec = "";
      this._seenKeyframe = false;
      this._fallbackTimer = null;
      this._fallbackInFlight = false;
      this._reconnectTimer = null;
      this._frameCount = 0;
      this._fpsTimer = null;
      this._streamMode = "disconnected";
    }

    _notifyHandshakeSettled() {
      if (this._handshakeSettled) {
        return;
      }
      this._handshakeSettled = true;
      if (typeof this.onHandshakeSettled === "function") {
        this.onHandshakeSettled();
      }
    }

    start() {
      if (this._started && !this._closed) {
        return;
      }
      this._started = true;
      this._closed = false;
      this._handshakeSettled = false;
      this._startFpsMeter();
      if (typeof WebSocket === "undefined" || typeof VideoDecoder === "undefined") {
        this._enterFallback();
        this._notifyHandshakeSettled();
        return;
      }
      this._connectWs();
    }

    stop() {
      this._closed = true;
      this._started = false;
      this._notifyHandshakeSettled();
      this._stopFpsMeter();
      this._stopFallback();
      if (this._reconnectTimer) {
        clearTimeout(this._reconnectTimer);
        this._reconnectTimer = null;
      }
      if (this._ws) {
        try {
          this._ws.close(1000, "client_stop");
        } catch (_err) {
          // ignore
        }
        this._ws = null;
      }
      this._closeDecoders();
      this._setStreamMode("disconnected");
    }

    updateConfig(partial) {
      this.config = Object.assign({}, this.config, partial || {});
      if (!this.config.audio) {
        this._closeAudio();
      } else {
        this._ensureAudio();
      }
      if (this._ws) {
        const previous = this._ws;
        this._ws = null;
        try {
          previous.close(1000, "stream_config");
        } catch (_err) {
          // ignore
        }
        this._closeDecoders();
        this._accumulator.reset();
        this._seenKeyframe = false;
        this._connectWs();
      }
    }

    requestIdr() {
      if (this._ws && this._ws.readyState === WebSocket.OPEN) {
        this._ws.send(JSON.stringify({ type: "requestIdr" }));
      }
    }

    sendControl(message) {
      if (this._ws && this._ws.readyState === WebSocket.OPEN) {
        this._ws.send(JSON.stringify(message));
        return true;
      }
      return false;
    }

    _setStreamMode(mode) {
      if (this._streamMode !== mode) {
        this._streamMode = mode;
        this.onStateChange(mode);
      }
    }

    _startFpsMeter() {
      this._stopFpsMeter();
      this._frameCount = 0;
      this._fpsTimer = setInterval(() => {
        this.onFps(this._frameCount);
        this._frameCount = 0;
      }, 1000);
    }

    _stopFpsMeter() {
      if (this._fpsTimer) {
        clearInterval(this._fpsTimer);
        this._fpsTimer = null;
      }
    }

    _wsUrl() {
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const query = new URLSearchParams({
        maxSize: String(this.config.maxSize),
        fps: String(this.config.fps),
        bitrate: String(this.config.bitrate),
        audio: this.config.audio ? "1" : "0",
      });
      return (
        proto +
        "//" +
        window.location.host +
        "/v1/instances/" +
        encodeURIComponent(this.instance) +
        "/stream?" +
        query.toString()
      );
    }

    _connectWs() {
      if (this._closed) {
        return;
      }
      this._stopFallback();
      this._accumulator.reset();
      this._seenKeyframe = false;
      this._setStreamMode("connecting");
      const token = this.api.getToken();
      let ws;
      try {
        ws = new WebSocket(this._wsUrl(), ["xenoid.v1", "xenoid.token." + token]);
      } catch (_err) {
        this._enterFallback();
        this._notifyHandshakeSettled();
        return;
      }
      ws.binaryType = "arraybuffer";
      this._ws = ws;

      ws.onopen = () => {
        if (this._closed || this._ws !== ws) {
          this._notifyHandshakeSettled();
          return;
        }
        this._wsReconnectDelayMs = 3000;
        if (this._reconnectTimer) {
          clearTimeout(this._reconnectTimer);
          this._reconnectTimer = null;
        }
        this._setStreamMode("webcodecs");
        this._notifyHandshakeSettled();
        ws.send(JSON.stringify({ type: "requestIdr" }));
      };

      ws.onmessage = (event) => {
        if (this._closed || this._ws !== ws) {
          return;
        }
        if (event.data instanceof ArrayBuffer) {
          this._handleBinaryChunk(new Uint8Array(event.data));
        }
      };

      ws.onerror = () => {
        // handled cleanly in onclose
      };

      ws.onclose = (ev) => {
        const stale = this._ws !== ws;
        if (this._ws === ws) {
          this._ws = null;
        }
        this._notifyHandshakeSettled();
        if (stale || this._closed) {
          return;
        }
        if (ev && ev.code === 1008) {
          const reason = (ev.reason || "").toString();
          const msg =
            reason === "unauthorized"
              ? "Session token revoked or unauthorized"
              : reason === "control_scope_required" || reason === "insufficient_scope"
              ? "Control action rejected by server policy (read-only token)"
              : reason
              ? "Stream closed by server policy (" + reason + ")"
              : "Control action rejected by server policy (read-only token)";
          this.onPolicyReject(msg);
          this._setStreamMode("disconnected");
          return;
        }
        this._enterFallback();
      };
    }

    _handleBinaryChunk(bytes) {
      let frames;
      try {
        frames = this._accumulator.push(bytes);
      } catch (_err) {
        this._accumulator.reset();
        this.requestIdr();
        return;
      }
      for (let i = 0; i < frames.length; i += 1) {
        this._handleFrame(frames[i]);
      }
    }

    _handleFrame(frame) {
      if (frame.frameType === XNDS_FRAME.DISPLAY_INFO) {
        const info = parseDisplayInfoPayload(frame.payload);
        if (info) {
          this.displayWidth = info.width;
          this.displayHeight = info.height;
          this.rotation = info.rotation;
          if (this.canvas.width !== info.width || this.canvas.height !== info.height) {
            this.canvas.width = info.width;
            this.canvas.height = info.height;
          }
          this.onDisplayInfo(info);
        }
        return;
      }

      if (frame.frameType === XNDS_FRAME.AVC_CONFIG) {
        this._avcConfig = frame.payload;
        const codec = extractAvcCodecFromAnnexB(frame.payload);
        this._configureVideoDecoder(codec);
        return;
      }

      if (
        frame.frameType === XNDS_FRAME.AVC_KEYFRAME ||
        frame.frameType === XNDS_FRAME.AVC_DELTA
      ) {
        const isKey = frame.frameType === XNDS_FRAME.AVC_KEYFRAME;
        if (!isKey && !this._seenKeyframe) {
          return;
        }
        if (!this._videoDecoder || this._videoDecoder.state !== "configured") {
          this._configureVideoDecoder(this._configuredCodec || "avc1.42e01f");
        }
        if (!this._videoDecoder || this._videoDecoder.state !== "configured") {
          return;
        }
        if (this._videoDecoder.decodeQueueSize > 4 && !isKey) {
          return;
        }
        const data = isKey
          ? concatAnnexBConfigAndFrame(this._avcConfig, frame.payload)
          : frame.payload;
        try {
          const chunk = new EncodedVideoChunk({
            type: isKey ? "key" : "delta",
            timestamp: frame.ptsUs,
            data,
          });
          this._videoDecoder.decode(chunk);
          if (isKey) {
            this._seenKeyframe = true;
          }
        } catch (_err) {
          this._seenKeyframe = false;
          this.requestIdr();
        }
        return;
      }

      if (frame.frameType === XNDS_FRAME.OPUS_AUDIO) {
        if (!this.config.audio || frame.payload.byteLength === 0) {
          return;
        }
        this._decodeAudioPacket(frame.ptsUs, frame.payload);
      }
      if (frame.frameType === XNDS_FRAME.HEARTBEAT) {
        this.lastHeartbeatAt = Date.now();
      }
    }

    _configureVideoDecoder(codec) {
      if (typeof VideoDecoder === "undefined") {
        this._enterFallback();
        return;
      }
      if (
        this._videoDecoder &&
        this._videoDecoder.state === "configured" &&
        this._configuredCodec === codec
      ) {
        return;
      }
      if (this._videoDecoder) {
        try {
          this._videoDecoder.close();
        } catch (_err) {
          // ignore
        }
        this._videoDecoder = null;
      }
      try {
        this._videoDecoder = new VideoDecoder({
          output: (videoFrame) => {
            this._renderVideoFrame(videoFrame);
          },
          error: () => {
            this._seenKeyframe = false;
            this._enterFallback();
          },
        });
        this._videoDecoder.configure({
          codec,
          optimizeForLatency: true,
          avc: { format: "annexb" },
        });
        this._configuredCodec = codec;
        this._seenKeyframe = false;
      } catch (_err) {
        this._enterFallback();
      }
    }

    _renderVideoFrame(videoFrame) {
      try {
        const w = videoFrame.displayWidth || videoFrame.codedWidth;
        const h = videoFrame.displayHeight || videoFrame.codedHeight;
        if (w > 0 && h > 0) {
          if (this.canvas.width !== w || this.canvas.height !== h) {
            this.canvas.width = w;
            this.canvas.height = h;
          }
          this.ctx.drawImage(videoFrame, 0, 0, w, h);
          this._frameCount += 1;
        }
      } finally {
        videoFrame.close();
      }
    }

    _ensureAudio() {
      if (typeof AudioDecoder === "undefined") {
        return;
      }
      const AudioCtor = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtor) {
        return;
      }
      if (!this._audioCtx) {
        this._audioCtx = new AudioCtor({ sampleRate: 48000 });
        this._nextAudioTime = 0;
      }
      if (this._audioCtx.state === "suspended") {
        this._audioCtx.resume().catch(() => {});
      }
      if (!this._audioDecoder) {
        try {
          this._audioDecoder = new AudioDecoder({
            output: (audioData) => {
              this._playAudioData(audioData);
            },
            error: () => {
              this._closeAudio();
            },
          });
          this._audioDecoder.configure({
            codec: "opus",
            sampleRate: 48000,
            numberOfChannels: 2,
          });
        } catch (_err) {
          this._closeAudio();
        }
      }
    }

    _decodeAudioPacket(ptsUs, payload) {
      if (!this._audioDecoder) {
        this._ensureAudio();
      }
      if (!this._audioDecoder || this._audioDecoder.state !== "configured") {
        return;
      }
      try {
        const chunk = new EncodedAudioChunk({
          type: "key",
          timestamp: ptsUs,
          data: payload,
        });
        this._audioDecoder.decode(chunk);
      } catch (_err) {
        // drop malformed audio frame cleanly
      }
    }

    _playAudioData(audioData) {
      try {
        if (!this._audioCtx || !this.config.audio) {
          return;
        }
        const channels = Math.max(1, audioData.numberOfChannels || 2);
        const frames = audioData.numberOfFrames;
        const rate = audioData.sampleRate || 48000;
        if (frames <= 0) {
          return;
        }
        const audioBuf = this._audioCtx.createBuffer(channels, frames, rate);
        for (let ch = 0; ch < channels; ch += 1) {
          const out = new Float32Array(frames);
          audioData.copyTo(out, { planeIndex: ch, format: "f32-planar" });
          audioBuf.copyToChannel(out, ch);
        }
        const src = this._audioCtx.createBufferSource();
        src.buffer = audioBuf;
        src.connect(this._audioCtx.destination);
        const now = this._audioCtx.currentTime;
        if (this._nextAudioTime < now || this._nextAudioTime - now > 0.25) {
          this._nextAudioTime = now + 0.02;
        }
        src.start(this._nextAudioTime);
        this._nextAudioTime += audioBuf.duration;
      } catch (_err) {
        // ignore audio scheduling jitter
      } finally {
        audioData.close();
      }
    }

    _closeAudio() {
      if (this._audioDecoder) {
        try {
          this._audioDecoder.close();
        } catch (_err) {
          // ignore
        }
        this._audioDecoder = null;
      }
      if (this._audioCtx) {
        try {
          this._audioCtx.close();
        } catch (_err) {
          // ignore
        }
        this._audioCtx = null;
      }
      this._nextAudioTime = 0;
    }

    _closeDecoders() {
      if (this._videoDecoder) {
        try {
          this._videoDecoder.close();
        } catch (_err) {
          // ignore
        }
        this._videoDecoder = null;
      }
      this._configuredCodec = "";
      this._avcConfig = null;
      this._seenKeyframe = false;
      this._closeAudio();
    }

    async _fetchFallbackFrame() {
      if (this._closed || this._fallbackInFlight) {
        return;
      }
      this._fallbackInFlight = true;
      try {
        const url =
          "/v1/instances/" +
          encodeURIComponent(this.instance) +
          "/screenshot?maxSize=" +
          encodeURIComponent(String(this.config.maxSize)) +
          "&format=jpeg&quality=75";
        const res = await this.api.restBlob(url);
        if (this._closed) {
          return;
        }
        const bitmap = await createImageBitmap(res.blob);
        try {
          if (this.canvas.width !== bitmap.width || this.canvas.height !== bitmap.height) {
            this.canvas.width = bitmap.width;
            this.canvas.height = bitmap.height;
            this.displayWidth = bitmap.width;
            this.displayHeight = bitmap.height;
            this.onDisplayInfo({ width: bitmap.width, height: bitmap.height, rotation: 0 });
          }
          this.ctx.drawImage(bitmap, 0, 0);
          this._frameCount += 1;
        } finally {
          bitmap.close();
        }
      } catch (err) {
        if (err && err.status === 429) {
          throw err;
        }
        // keep fallback quiet when instance is stopped or temporarily unreachable
      } finally {
        this._fallbackInFlight = false;
      }
    }

    _scheduleWsReconnect() {
      if (
        this._closed ||
        this._reconnectTimer ||
        typeof WebSocket === "undefined" ||
        typeof VideoDecoder === "undefined"
      ) {
        return;
      }
      const delay = this._wsReconnectDelayMs || 3000;
      this._wsReconnectDelayMs = Math.min(30000, Math.round(delay * 2));
      this._reconnectTimer = setTimeout(() => {
        this._reconnectTimer = null;
        if (this._closed || this._ws) {
          return;
        }
        if (typeof document !== "undefined" && document.hidden) {
          this._scheduleWsReconnect();
          return;
        }
        this._connectWs();
      }, delay);
    }

    _enterFallback() {
      if (this._closed) {
        return;
      }
      this._closeDecoders();
      this._setStreamMode("jpeg");
      this._stopFallback();
      this._scheduleWsReconnect();
      if (this.mode === "wall" && this.fallbackScheduler) {
        this.fallbackScheduler.register(this._fallbackKey, () => this._fetchFallbackFrame());
        return;
      }
      this._fallbackBackoffMs = Math.max(1000, this.getFallbackIntervalMs());
      const scheduleWorkbenchPoll = (delayMs) => {
        if (this._closed) {
          return;
        }
        this._fallbackTimer = setTimeout(async () => {
          this._fallbackTimer = null;
          if (this._closed) {
            return;
          }
          if (typeof document !== "undefined" && document.hidden) {
            scheduleWorkbenchPoll(2000);
            return;
          }
          const baseDelay = Math.max(1000, this.getFallbackIntervalMs());
          let nextDelay = baseDelay;
          try {
            await this._fetchFallbackFrame();
            this._fallbackBackoffMs = baseDelay;
          } catch (err) {
            if (err && err.status === 429) {
              const retryMs =
                typeof err.retryAfterSeconds === "number" && err.retryAfterSeconds > 0
                  ? Math.ceil(err.retryAfterSeconds * 1000)
                  : 0;
              nextDelay = Math.min(10000, Math.max(retryMs, this._fallbackBackoffMs));
              this._fallbackBackoffMs = Math.min(10000, this._fallbackBackoffMs * 2);
            }
          }
          scheduleWorkbenchPoll(nextDelay);
        }, delayMs);
      };
      scheduleWorkbenchPoll(0);
    }

    _stopFallback() {
      if (this.mode === "wall" && this.fallbackScheduler) {
        this.fallbackScheduler.unregister(this._fallbackKey);
      }
      if (this._fallbackTimer) {
        clearTimeout(this._fallbackTimer);
        this._fallbackTimer = null;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Console Application Controller
  // ---------------------------------------------------------------------------

  const state = {
    view: "fleet",
    scopes: new Set(),
    availableTools: new Set(),
    instances: [],
    instanceMeta: new Map(),
    selectedInstances: new Set(),
    density: 9,
    page: 1,
    search: "",
    syncMasterEnabled: false,
    syncMasterInstance: "",
    wallStreams: new Map(),
    wallTileEls: new Map(),
    renderedWallNames: [],
    telemetryInFlight: false,
    telemetryPending: null,
    serverLimits: { requestsPerMinute: 600, maxStreams: 32 },
    countries: [],
    activeInstance: "",
    activeTab: "apps",
    workbenchStream: null,
    audioEnabled: false,
    recording: false,
    recordedSteps: [],
    activeJobId: "",
    activeJobTimer: null,
    uiHierarchy: null,
    uiOverlayEnabled: false,
    uiHoveredNode: null,
    uiSelectedNode: null,
    logcatPollTimer: null,
    pointerSlots: new Map(),
    pointerStarts: new Map(),
    appsPackages: [],
    modalConfirmFn: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function hasScope(scope) {
    if (state.scopes.has("admin") && (scope === "read" || scope === "control")) {
      return true;
    }
    return state.scopes.has(scope);
  }

  function hasAnyScope(list) {
    for (let i = 0; i < list.length; i += 1) {
      if (hasScope(list[i])) {
        return true;
      }
    }
    return false;
  }

  function toast(message, kind) {
    const region = el("toast-region");
    const box = document.createElement("div");
    box.className =
      "toast " + (kind === "error" ? "toast-err" : kind === "ok" ? "toast-ok" : "toast-info");
    box.textContent = String(message);
    region.appendChild(box);
    setTimeout(() => {
      if (box.parentNode === region) {
        region.removeChild(box);
      }
    }, 4000);
  }

  function applyScopeVisibility() {
    const scopeBadges = el("scope-badges");
    clearNode(scopeBadges);
    Array.from(state.scopes)
      .sort()
      .forEach((sc) => {
        const span = document.createElement("span");
        span.className = "badge badge-accent";
        span.textContent = sc;
        scopeBadges.appendChild(span);
      });

    document.querySelectorAll("[data-require-scope]").forEach((node) => {
      const req = node.getAttribute("data-require-scope");
      node.hidden = !hasScope(req);
    });
    document.querySelectorAll("[data-require-any-scope]").forEach((node) => {
      const list = (node.getAttribute("data-require-any-scope") || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      node.hidden = !hasAnyScope(list);
    });
  }

  function openModal(title, bodyBuilder, onConfirm, confirmLabel) {
    el("modal-title").textContent = title;
    const body = el("modal-body");
    clearNode(body);
    bodyBuilder(body);
    el("modal-confirm-btn").textContent = confirmLabel || "Confirm";
    state.modalConfirmFn = onConfirm;
    el("modal-backdrop").hidden = false;
  }

  function closeModal() {
    el("modal-backdrop").hidden = true;
    state.modalConfirmFn = null;
  }

  const api = new ConsoleApiClient(() => {
    signOut("Session expired or token rejected.");
  });

  function signOut(message) {
    stopAllWallStreams();
    stopWorkbenchStream();
    stopLogcatPoll();
    stopJobPoll();
    api.clearToken();
    try {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    } catch (_err) {
      // ignore
    }
    state.scopes.clear();
    state.availableTools.clear();
    state.instances = [];
    state.selectedInstances.clear();
    state.activeInstance = "";
    el("app-shell").hidden = true;
    el("auth-gate").hidden = false;
    el("auth-token-input").value = "";
    const errBox = el("auth-error");
    if (message) {
      errBox.textContent = message;
      errBox.hidden = false;
    } else {
      errBox.hidden = true;
    }
  }

  function applyServerLimits(resp) {
    const limits = resp && typeof resp.limits === "object" && resp.limits ? resp.limits : null;
    if (!limits) {
      return;
    }
    if (typeof limits.requestsPerMinute === "number" && limits.requestsPerMinute > 0) {
      state.serverLimits.requestsPerMinute = limits.requestsPerMinute;
      wallFallbackScheduler.configureBudget(limits.requestsPerMinute);
    }
    if (typeof limits.maxStreams === "number" && limits.maxStreams > 0) {
      state.serverLimits.maxStreams = limits.maxStreams;
    }
  }

  async function authenticate(token, saveToSession) {
    const trimmed = String(token || "").trim();
    if (!trimmed) {
      throw new Error("Token is required.");
    }
    api.setToken(trimmed);
    const [instResp, toolsResp] = await Promise.all([
      api.restJson("GET", "/v1/instances"),
      api.mcp("tools/list", {}),
    ]);
    const toolList = (toolsResp && toolsResp.tools) || [];
    const scopes = inferScopesFromTools(toolList, toolsResp && toolsResp._meta);
    state.scopes = new Set(scopes);
    state.availableTools = new Set(toolList.map((t) => t.name));
    state.instances = Array.isArray(instResp && instResp.instances) ? instResp.instances : [];
    applyServerLimits(instResp);
    if (saveToSession) {
      try {
        window.sessionStorage.setItem(SESSION_TOKEN_KEY, trimmed);
      } catch (_err) {
        // ignore
      }
    }
    el("auth-error").hidden = true;
    el("auth-gate").hidden = true;
    el("app-shell").hidden = false;
    applyScopeVisibility();
    await loadCountryCatalog();
    showView("fleet");
    refreshFleetTelemetry({ skipInventory: true });
  }

  async function loadCountryCatalog() {
    if (state.instances.length === 0) {
      return;
    }
    try {
      const sample = state.instances[0].instanceName;
      const res = await api.callTool("xenoid_location_list", { instance: sample });
      const list = Array.isArray(res && res.countries) ? res.countries : [];
      state.countries = list;
    } catch (_err) {
      state.countries = [
        { code: "SG", name: "Singapore", carrier: "Singtel", timezone: "Asia/Singapore" },
        { code: "US", name: "United States", carrier: "T-Mobile", timezone: "America/Los_Angeles" },
        { code: "GB", name: "United Kingdom", carrier: "EE", timezone: "Europe/London" },
        { code: "JP", name: "Japan", carrier: "NTT docomo", timezone: "Asia/Tokyo" },
        { code: "DE", name: "Germany", carrier: "Telekom", timezone: "Europe/Berlin" },
      ];
    }
    const batchSelect = el("batch-country-select");
    clearNode(batchSelect);
    state.countries.forEach((c) => {
      const opt = document.createElement("option");
      const code = c.code || c.countryCode || c.country || "";
      opt.value = code;
      opt.textContent = code + (c.name ? " - " + c.name : "");
      batchSelect.appendChild(opt);
    });
  }

  function showView(viewName) {
    state.view = viewName;
    el("view-fleet").hidden = viewName !== "fleet";
    el("view-workbench").hidden = viewName !== "workbench";
    el("nav-fleet-btn").classList.toggle("is-active", viewName === "fleet");
    el("nav-workbench-btn").classList.toggle("is-active", viewName === "workbench");
    if (viewName === "fleet") {
      stopWorkbenchStream();
      stopLogcatPoll();
      renderFleetWall();
    } else {
      stopAllWallStreams();
      if (!state.activeInstance && state.instances.length > 0) {
        state.activeInstance = state.instances[0].instanceName;
      }
      if (state.activeInstance) {
        mountWorkbench(state.activeInstance);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Fleet Matrix Wall View
  // ---------------------------------------------------------------------------

  const WALL_HANDSHAKE_CONCURRENCY = 4;
  const wallFallbackScheduler = new WallFallbackScheduler();
  const wallStreamStarter = new WallStreamStarter(WALL_HANDSHAKE_CONCURRENCY, 2000);

  function stopAllWallStreams() {
    wallStreamStarter.clear();
    wallFallbackScheduler.clear();
    state.wallStreams.forEach((session) => session.stop());
    state.wallStreams.clear();
    state.wallTileEls.clear();
    state.renderedWallNames = [];
  }

  function filteredInstances() {
    const q = state.search.trim().toLowerCase();
    if (!q) {
      return state.instances.slice();
    }
    return state.instances.filter((item) => {
      const name = String(item.instanceName || "").toLowerCase();
      const meta = state.instanceMeta.get(item.instanceName) || {};
      const country = String(meta.country || "").toLowerCase();
      const fg = String(meta.foregroundPackage || "").toLowerCase();
      return name.includes(q) || country.includes(q) || fg.includes(q);
    });
  }

  function updateBatchBar() {
    const count = state.selectedInstances.size;
    el("fleet-selected-count").textContent = count + " selected";
    el("fleet-batch-bar").hidden = count === 0 || !hasScope("control");
    const masterLabel = el("sync-master-label");
    el("sync-master-toggle").textContent =
      "Sync Master Control: " + (state.syncMasterEnabled ? "On" : "Off");
    el("sync-master-toggle").classList.toggle("btn-active", state.syncMasterEnabled);
    if (state.syncMasterEnabled) {
      masterLabel.hidden = false;
      masterLabel.textContent = "Master: " + (state.syncMasterInstance || "pick a tile");
    } else {
      masterLabel.hidden = true;
    }
  }

  function fanOutMasterControl(masterInstance, payload) {
    if (!state.syncMasterEnabled || masterInstance !== state.syncMasterInstance) {
      return;
    }
    const masterStream = state.wallStreams.get(masterInstance);
    const mw = (masterStream && masterStream.displayWidth) || 1440;
    const mh = (masterStream && masterStream.displayHeight) || 3120;

    state.selectedInstances.forEach((targetName) => {
      if (targetName === masterInstance) {
        return;
      }
      const targetStream = state.wallStreams.get(targetName);
      const tw = (targetStream && targetStream.displayWidth) || 1440;
      const th = (targetStream && targetStream.displayHeight) || 3120;
      const mapped = Object.assign({}, payload);
      if (typeof payload.x === "number" && typeof payload.y === "number") {
        const norm = normalizePointerCoords(payload.x, payload.y, mw, mh);
        const dst = denormalizePointerCoords(norm.xNorm, norm.yNorm, tw, th);
        mapped.x = dst.x;
        mapped.y = dst.y;
      }
      if (targetStream && targetStream.sendControl(mapped)) {
        return;
      }
      if (mapped.type === "pointerUp" && typeof mapped.x === "number") {
        api.callTool("xenoid_input_tap", { instance: targetName, x: mapped.x, y: mapped.y }).catch(() => {});
      }
    });
  }

  function getVisibleWallPageItems() {
    const list = filteredInstances();
    const totalPages = Math.max(1, Math.ceil(list.length / state.density));
    if (state.page > totalPages) {
      state.page = totalPages;
    }
    const start = (state.page - 1) * state.density;
    return {
      list,
      totalPages,
      pageItems: list.slice(start, start + state.density),
    };
  }

  function applyTileTelemetryToDom(refs, inst) {
    const name = inst.instanceName;
    const meta = state.instanceMeta.get(name) || {};
    const convState = meta.convergenceState || inst.state || "unknown";
    refs.stateBadge.className =
      "badge " +
      (convState === "running" || convState === "ready"
        ? "badge-ok"
        : convState === "stopped"
          ? "badge-warn"
          : "");
    refs.stateBadge.textContent = convState;
    refs.countryBadge.textContent = meta.country || "--";
    refs.proxyBadge.className =
      "badge " +
      (meta.proxyHealthy === true
        ? "badge-ok"
        : meta.proxyHealthy === false
          ? "badge-danger"
          : "");
    refs.proxyBadge.textContent =
      meta.proxyHealthy === true
        ? "Proxy OK"
        : meta.proxyHealthy === false
          ? "Proxy Err"
          : "Proxy Off";
    refs.batBadge.textContent =
      typeof meta.batteryPct === "number" ? "Bat " + meta.batteryPct + "%" : "Bat --";
    refs.appLabel.textContent = meta.foregroundPackage || "Idle";

    const isSelected = state.selectedInstances.has(name);
    const isMaster = state.syncMasterEnabled && state.syncMasterInstance === name;
    refs.tile.classList.toggle("is-selected", isSelected);
    refs.tile.classList.toggle("is-master", isMaster);
    if (refs.checkbox) {
      refs.checkbox.checked = isSelected;
    }
    if (refs.masterBtn) {
      refs.masterBtn.hidden = !state.syncMasterEnabled;
      refs.masterBtn.className = "btn-sm" + (isMaster ? " btn-active" : "");
      refs.masterBtn.textContent = isMaster ? "Master" : "Set Master";
    }
  }

  function updateWallTileUi() {
    const { totalPages, pageItems } = getVisibleWallPageItems();
    el("fleet-page-label").textContent = "Page " + state.page + " / " + totalPages;
    el("fleet-prev-btn").disabled = state.page <= 1;
    el("fleet-next-btn").disabled = state.page >= totalPages;
    const byName = new Map(pageItems.map((inst) => [inst.instanceName, inst]));
    state.wallTileEls.forEach((refs, name) => {
      const inst = byName.get(name);
      if (inst) {
        applyTileTelemetryToDom(refs, inst);
      }
    });
    updateBatchBar();
  }

  function renderFleetWall() {
    const grid = el("fleet-grid");
    grid.className = "matrix-grid matrix-grid--" + state.density;

    const { list, totalPages, pageItems } = getVisibleWallPageItems();
    el("fleet-page-label").textContent = "Page " + state.page + " / " + totalPages;
    el("fleet-prev-btn").disabled = state.page <= 1;
    el("fleet-next-btn").disabled = state.page >= totalPages;

    if (list.length === 0) {
      stopAllWallStreams();
      clearNode(grid);
      el("fleet-empty").hidden = false;
      updateBatchBar();
      return;
    }
    el("fleet-empty").hidden = true;

    const nextNames = pageItems.map((inst) => inst.instanceName);
    const nextNameSet = new Set(nextNames);

    // Detach dropped streams from the startup queue before stopping them so
    // stopping an in-flight stream never starts another stream about to be dropped.
    wallStreamStarter.prune(nextNameSet);
    Array.from(state.wallStreams.keys()).forEach((existingName) => {
      if (!nextNameSet.has(existingName)) {
        const oldStream = state.wallStreams.get(existingName);
        if (oldStream) {
          oldStream.stop();
        }
        state.wallStreams.delete(existingName);
        state.wallTileEls.delete(existingName);
      }
    });

    clearNode(grid);
    const visibleWallStreams = [];
    state.renderedWallNames = nextNames;

    pageItems.forEach((inst) => {
      const name = inst.instanceName;
      const existingRefs = state.wallTileEls.get(name);
      const existingStream = state.wallStreams.get(name);
      if (existingRefs && existingStream && !existingStream._closed) {
        applyTileTelemetryToDom(existingRefs, inst);
        grid.appendChild(existingRefs.tile);
        visibleWallStreams.push(existingStream);
        return;
      }
      const tile = document.createElement("article");
      tile.className = "device-tile";

      const header = document.createElement("div");
      header.className = "tile-header";

      const titleRow = document.createElement("div");
      titleRow.className = "tile-title-row";

      let checkbox = null;
      if (hasScope("control")) {
        checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.className = "tile-checkbox";
        checkbox.setAttribute("aria-label", "Select " + name);
        checkbox.addEventListener("change", () => {
          if (checkbox.checked) {
            state.selectedInstances.add(name);
            tile.classList.add("is-selected");
          } else {
            state.selectedInstances.delete(name);
            tile.classList.remove("is-selected");
          }
          updateBatchBar();
        });
        titleRow.appendChild(checkbox);
      }

      const titleSpan = document.createElement("span");
      titleSpan.className = "tile-name";
      titleSpan.textContent = name;
      titleRow.appendChild(titleSpan);
      header.appendChild(titleRow);

      const actionBtns = document.createElement("div");
      actionBtns.className = "toolbar-group";
      let masterBtn = null;
      if (hasScope("control")) {
        masterBtn = document.createElement("button");
        masterBtn.type = "button";
        masterBtn.addEventListener("click", () => {
          state.syncMasterInstance = name;
          state.selectedInstances.add(name);
          updateWallTileUi();
        });
        actionBtns.appendChild(masterBtn);
      }

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn-sm btn-primary";
      openBtn.textContent = "Open";
      openBtn.addEventListener("click", () => {
        state.activeInstance = name;
        showView("workbench");
      });
      actionBtns.appendChild(openBtn);
      header.appendChild(actionBtns);
      tile.appendChild(header);

      const screenWrap = document.createElement("div");
      screenWrap.className = "tile-screen-wrap";
      const canvas = document.createElement("canvas");
      canvas.className = "tile-canvas";
      canvas.tabIndex = 0;
      const placeholder = document.createElement("div");
      placeholder.className = "tile-placeholder";
      placeholder.textContent = "Connecting preview...";
      screenWrap.appendChild(canvas);
      screenWrap.appendChild(placeholder);
      tile.appendChild(screenWrap);

      const badges = document.createElement("div");
      badges.className = "tile-badges";
      const stateBadge = document.createElement("span");
      badges.appendChild(stateBadge);

      const countryBadge = document.createElement("span");
      countryBadge.className = "badge";
      badges.appendChild(countryBadge);

      const proxyBadge = document.createElement("span");
      badges.appendChild(proxyBadge);

      const batBadge = document.createElement("span");
      batBadge.className = "badge";
      badges.appendChild(batBadge);
      tile.appendChild(badges);

      const footer = document.createElement("div");
      footer.className = "tile-footer";
      const appLabel = document.createElement("span");
      appLabel.className = "tile-app-label";
      footer.appendChild(appLabel);
      tile.appendChild(footer);

      const refs = {
        tile,
        checkbox,
        masterBtn,
        stateBadge,
        countryBadge,
        proxyBadge,
        batBadge,
        appLabel,
      };
      state.wallTileEls.set(name, refs);
      applyTileTelemetryToDom(refs, inst);

      grid.appendChild(tile);

      const stream = new DeviceStreamSession({
        instance: name,
        canvas,
        api,
        mode: "wall",
        fallbackScheduler: wallFallbackScheduler,
        config: { maxSize: 480, fps: 10, bitrate: 800000, audio: false },
        onStateChange: (mode) => {
          placeholder.hidden = mode === "webcodecs" || mode === "jpeg";
          if (mode === "connecting") {
            placeholder.textContent = "Connecting preview...";
          } else if (mode === "disconnected") {
            placeholder.textContent = "Offline";
          }
        },
        onPolicyReject: (msg) => toast(msg, "error"),
      });
      state.wallStreams.set(name, stream);
      visibleWallStreams.push(stream);

      attachTileSyncHandlers(canvas, name, stream);
    });

    wallStreamStarter.sync(visibleWallStreams);
    updateBatchBar();
  }

  function mapClientToCanvasCoords(canvas, clientX, clientY, displayW, displayH) {
    const rect = canvas.getBoundingClientRect();
    const rx = (clientX - rect.left) / Math.max(1, rect.width);
    const ry = (clientY - rect.top) / Math.max(1, rect.height);
    return {
      x: Math.round(clamp01(rx) * displayW),
      y: Math.round(clamp01(ry) * displayH),
    };
  }

  function attachTileSyncHandlers(canvas, instanceName, stream) {
    let activeDown = false;
    canvas.addEventListener("pointerdown", (ev) => {
      if (!hasScope("control") || !state.syncMasterEnabled || state.syncMasterInstance !== instanceName) {
        return;
      }
      ev.preventDefault();
      canvas.focus();
      canvas.setPointerCapture(ev.pointerId);
      activeDown = true;
      const pt = mapClientToCanvasCoords(
        canvas,
        ev.clientX,
        ev.clientY,
        stream.displayWidth,
        stream.displayHeight
      );
      const msg = { type: "pointerDown", slot: 0, x: pt.x, y: pt.y, pressure: 50 };
      stream.sendControl(msg);
      fanOutMasterControl(instanceName, msg);
    });
    canvas.addEventListener("pointermove", (ev) => {
      if (!activeDown) {
        return;
      }
      const pt = mapClientToCanvasCoords(
        canvas,
        ev.clientX,
        ev.clientY,
        stream.displayWidth,
        stream.displayHeight
      );
      const msg = { type: "pointerMove", slot: 0, x: pt.x, y: pt.y, pressure: 50 };
      stream.sendControl(msg);
      fanOutMasterControl(instanceName, msg);
    });
    canvas.addEventListener("pointerup", (ev) => {
      if (!activeDown) {
        return;
      }
      activeDown = false;
      const pt = mapClientToCanvasCoords(
        canvas,
        ev.clientX,
        ev.clientY,
        stream.displayWidth,
        stream.displayHeight
      );
      const msg = { type: "pointerUp", slot: 0, x: pt.x, y: pt.y };
      stream.sendControl(msg);
      fanOutMasterControl(instanceName, msg);
    });
    canvas.addEventListener("keydown", (ev) => {
      if (!hasScope("control") || !state.syncMasterEnabled || state.syncMasterInstance !== instanceName) {
        return;
      }
      let msg = null;
      if (ev.key === "Enter") {
        msg = { type: "key", keycode: KEY_NAME_TO_CODE.KEY_ENTER, name: "KEY_ENTER" };
      } else if (ev.key === "Backspace") {
        msg = { type: "key", keycode: KEY_NAME_TO_CODE.KEY_BACKSPACE, name: "KEY_BACKSPACE" };
      } else if (ev.key === "Escape") {
        msg = { type: "key", keycode: KEY_NAME_TO_CODE.KEY_BACK, name: "KEY_BACK" };
      } else if (ev.key.length === 1 && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        msg = { type: "text", text: ev.key };
      }
      if (!msg) {
        return;
      }
      ev.preventDefault();
      stream.sendControl(msg);
      fanOutMasterControl(instanceName, msg);
    });
  }

  async function refreshFleetTelemetry(options) {
    const opts = options || {};
    if (state.telemetryInFlight) {
      const prev = state.telemetryPending;
      state.telemetryPending = {
        skipInventory: Boolean(prev ? prev.skipInventory && opts.skipInventory : opts.skipInventory),
      };
      return;
    }
    state.telemetryInFlight = true;
    try {
      if (!opts.skipInventory) {
        try {
          const resp = await api.restJson("GET", "/v1/instances");
          if (resp && Array.isArray(resp.instances)) {
            state.instances = resp.instances;
          }
          applyServerLimits(resp);
        } catch (_err) {
          return;
        }
      }
      const { pageItems } = getVisibleWallPageItems();
      const targetNames = pageItems.map((inst) => inst.instanceName).slice(0, 32);
      if (targetNames.length > 0) {
        try {
          const query =
            "?instances=" +
            encodeURIComponent(targetNames.join(",")) +
            "&concurrency=4";
          const fleet = await api.restJson("GET", "/v1/fleet/status" + query);
          const rows = Array.isArray(fleet && fleet.results) ? fleet.results : [];
          rows.forEach((row) => {
            const name = row && typeof row.instance === "string" ? row.instance : "";
            if (!name) {
              return;
            }
            const nextMeta = extractFleetTelemetryMeta(row, state.instanceMeta.get(name));
            state.instanceMeta.set(name, nextMeta);
          });
        } catch (_err) {
          // keep prior telemetry badges without fanning out per-instance requests
        }
      }
      if (state.view === "fleet") {
        if (canUpdateWallInPlace(state.renderedWallNames, targetNames)) {
          updateWallTileUi();
        } else {
          renderFleetWall();
        }
      }
      populateWorkbenchInstanceSelect();
    } finally {
      state.telemetryInFlight = false;
      const queued = state.telemetryPending;
      state.telemetryPending = null;
      if (queued && state.view === "fleet") {
        refreshFleetTelemetry(queued);
      }
    }
  }

  function showBatchResults(title, results) {
    el("fleet-batch-results-title").textContent = title;
    const list = el("fleet-batch-results-list");
    clearNode(list);
    results.forEach((row) => {
      const div = document.createElement("div");
      div.className = "batch-result-row";
      const left = document.createElement("span");
      left.className = "mono";
      left.textContent = row.instance;
      const right = document.createElement("span");
      right.className = "badge " + (row.ok ? "badge-ok" : "badge-danger");
      right.textContent = row.ok ? "OK" : String(row.error || "failed");
      div.appendChild(left);
      div.appendChild(right);
      list.appendChild(div);
    });
    el("fleet-batch-results").hidden = false;
  }

  async function runFleetBatch(title, fn) {
    const targets = Array.from(state.selectedInstances);
    if (targets.length === 0) {
      toast("Select at least one instance first.", "error");
      return;
    }
    el("batch-status-badge").textContent = "Running " + title + "...";
    const results = await Promise.all(
      targets.map(async (inst) => {
        try {
          const res = await fn(inst);
          const ok = !res || res.ok !== false;
          return { instance: inst, ok, error: ok ? null : (res && res.error) || "failed" };
        } catch (err) {
          return { instance: inst, ok: false, error: err.message || "failed" };
        }
      })
    );
    const okCount = results.filter((r) => r.ok).length;
    el("batch-status-badge").textContent = okCount + "/" + results.length + " succeeded";
    showBatchResults(title + " (" + okCount + "/" + results.length + ")", results);
    toast(title + ": " + okCount + "/" + results.length + " succeeded", okCount === results.length ? "ok" : "error");
    refreshFleetTelemetry();
  }

  // ---------------------------------------------------------------------------
  // Interactive Device Workbench
  // ---------------------------------------------------------------------------

  function populateWorkbenchInstanceSelect() {
    const sel = el("wb-instance-select");
    clearNode(sel);
    state.instances.forEach((inst) => {
      const opt = document.createElement("option");
      opt.value = inst.instanceName;
      opt.textContent = inst.instanceName;
      sel.appendChild(opt);
    });
    if (state.activeInstance) {
      sel.value = state.activeInstance;
    }
  }

  function stopWorkbenchStream() {
    if (state.workbenchStream) {
      state.workbenchStream.stop();
      state.workbenchStream = null;
    }
  }

  function mountWorkbench(instanceName) {
    state.activeInstance = instanceName;
    populateWorkbenchInstanceSelect();
    stopWorkbenchStream();

    const qualityKey = Number(el("wb-quality-select").value) || 720;
    const preset = QUALITY_PRESETS[qualityKey] || QUALITY_PRESETS[720];
    const canvas = el("wb-screen-canvas");
    const overlay = el("wb-overlay-canvas");

    const session = new DeviceStreamSession({
      instance: instanceName,
      canvas,
      api,
      mode: "workbench",
      getFallbackIntervalMs: () =>
        computeWorkbenchFallbackMs(state.serverLimits.requestsPerMinute),
      config: {
        maxSize: preset.maxSize,
        fps: preset.fps,
        bitrate: preset.bitrate,
        audio: state.audioEnabled,
      },
      onStateChange: (mode) => {
        const badge = el("wb-stream-badge");
        if (mode === "webcodecs") {
          badge.className = "badge badge-ok";
          badge.textContent = "WebCodecs H.264";
        } else if (mode === "jpeg") {
          badge.className = "badge badge-warn";
          badge.textContent = "JPEG Fallback";
        } else if (mode === "connecting") {
          badge.className = "badge badge-accent";
          badge.textContent = "Connecting";
        } else {
          badge.className = "badge";
          badge.textContent = "Disconnected";
        }
      },
      onDisplayInfo: (info) => {
        el("wb-resolution-label").textContent = info.width + "x" + info.height;
        overlay.width = info.width;
        overlay.height = info.height;
        renderUiOverlay();
      },
      onFps: (fps) => {
        el("wb-fps-label").textContent = fps + " fps";
      },
      onPolicyReject: (msg) => toast(msg, "error"),
    });
    state.workbenchStream = session;
    session.start();

    activateTab(state.activeTab);
  }

  function sendWorkbenchControl(payload) {
    if (!hasScope("control")) {
      toast("Control scope required.", "error");
      return;
    }
    const inst = state.activeInstance;
    if (!inst) {
      return;
    }
    const sent = state.workbenchStream && state.workbenchStream.sendControl(payload);
    if (!sent) {
      if (payload.type === "pointerUp" && typeof payload.x === "number") {
        api.callTool("xenoid_input_tap", { instance: inst, x: payload.x, y: payload.y }).catch(() => {});
      }
    }
  }

  function recordStep(step) {
    if (!state.recording) {
      return;
    }
    state.recordedSteps.push(step);
    renderAutomationSteps();
    el("auto-script-editor").value = generateAutomationScript(state.recordedSteps);
  }

  function setupWorkbenchCanvasInput() {
    const canvas = el("wb-screen-canvas");

    canvas.addEventListener("pointerdown", (ev) => {
      if (!hasScope("control") || !state.workbenchStream || state.uiOverlayEnabled) {
        return;
      }
      ev.preventDefault();
      canvas.focus();
      canvas.setPointerCapture(ev.pointerId);
      const slot = state.pointerSlots.size;
      if (slot >= 10) {
        return;
      }
      state.pointerSlots.set(ev.pointerId, slot);
      const pt = mapClientToCanvasCoords(
        canvas,
        ev.clientX,
        ev.clientY,
        state.workbenchStream.displayWidth,
        state.workbenchStream.displayHeight
      );
      state.pointerStarts.set(ev.pointerId, { x: pt.x, y: pt.y, ts: Date.now() });
      sendWorkbenchControl({
        type: "pointerDown",
        slot,
        x: pt.x,
        y: pt.y,
        pressure: Math.round((ev.pressure || 0.5) * 100),
      });
    });

    canvas.addEventListener("pointermove", (ev) => {
      if (!state.pointerSlots.has(ev.pointerId) || !state.workbenchStream) {
        return;
      }
      const slot = state.pointerSlots.get(ev.pointerId);
      const pt = mapClientToCanvasCoords(
        canvas,
        ev.clientX,
        ev.clientY,
        state.workbenchStream.displayWidth,
        state.workbenchStream.displayHeight
      );
      sendWorkbenchControl({
        type: "pointerMove",
        slot,
        x: pt.x,
        y: pt.y,
        pressure: Math.round((ev.pressure || 0.5) * 100),
      });
    });

    const finishPointer = (ev) => {
      if (!state.pointerSlots.has(ev.pointerId) || !state.workbenchStream) {
        return;
      }
      const slot = state.pointerSlots.get(ev.pointerId);
      const startInfo = state.pointerStarts.get(ev.pointerId);
      state.pointerSlots.delete(ev.pointerId);
      state.pointerStarts.delete(ev.pointerId);
      const pt = mapClientToCanvasCoords(
        canvas,
        ev.clientX,
        ev.clientY,
        state.workbenchStream.displayWidth,
        state.workbenchStream.displayHeight
      );
      sendWorkbenchControl({ type: "pointerUp", slot, x: pt.x, y: pt.y });

      if (state.recording && startInfo) {
        const dist = Math.hypot(pt.x - startInfo.x, pt.y - startInfo.y);
        if (dist > 28) {
          recordStep({
            type: "swipe",
            x1: startInfo.x,
            y1: startInfo.y,
            x2: pt.x,
            y2: pt.y,
            durationMs: Math.max(120, Date.now() - startInfo.ts),
          });
        } else {
          const hit = state.uiHierarchy && hitTestUiNode(state.uiHierarchy.root, pt.x, pt.y);
          const sel = hit && buildUiSelector(hit);
          if (sel) {
            recordStep({ type: "ui.tap", selector: sel });
          } else {
            recordStep({ type: "tap", x: pt.x, y: pt.y });
          }
        }
      }
    };

    canvas.addEventListener("pointerup", finishPointer);
    canvas.addEventListener("pointercancel", finishPointer);

    canvas.addEventListener(
      "wheel",
      (ev) => {
        if (!hasScope("control") || !state.workbenchStream) {
          return;
        }
        ev.preventDefault();
        const pt = mapClientToCanvasCoords(
          canvas,
          ev.clientX,
          ev.clientY,
          state.workbenchStream.displayWidth,
          state.workbenchStream.displayHeight
        );
        if (ev.ctrlKey || ev.altKey) {
          const zoomOut = ev.deltaY > 0;
          sendWorkbenchControl({
            type: "pinch",
            cx: pt.x,
            cy: pt.y,
            startRadius: zoomOut ? 260 : 100,
            endRadius: zoomOut ? 100 : 260,
            durationMs: 220,
          });
          return;
        }
        const dy = ev.deltaY > 0 ? -240 : 240;
        const y2 = Math.max(0, Math.min(state.workbenchStream.displayHeight, pt.y + dy));
        sendWorkbenchControl({ type: "pointerDown", slot: 0, x: pt.x, y: pt.y, pressure: 50 });
        sendWorkbenchControl({ type: "pointerMove", slot: 0, x: pt.x, y: Math.round((pt.y + y2) / 2), pressure: 50 });
        sendWorkbenchControl({ type: "pointerMove", slot: 0, x: pt.x, y: y2, pressure: 50 });
        sendWorkbenchControl({ type: "pointerUp", slot: 0, x: pt.x, y: y2 });
      },
      { passive: false }
    );

    canvas.addEventListener("keydown", (ev) => {
      if (!hasScope("control")) {
        return;
      }
      if (ev.key === "Enter") {
        ev.preventDefault();
        sendWorkbenchControl({ type: "key", keycode: KEY_NAME_TO_CODE.KEY_ENTER, name: "KEY_ENTER" });
        recordStep({ type: "key", name: "KEY_ENTER" });
      } else if (ev.key === "Backspace") {
        ev.preventDefault();
        sendWorkbenchControl({ type: "key", keycode: KEY_NAME_TO_CODE.KEY_BACKSPACE, name: "KEY_BACKSPACE" });
        recordStep({ type: "key", name: "KEY_BACKSPACE" });
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        sendWorkbenchControl({ type: "key", keycode: KEY_NAME_TO_CODE.KEY_BACK, name: "KEY_BACK" });
        recordStep({ type: "key", name: "KEY_BACK" });
      } else if (ev.key.length === 1 && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        ev.preventDefault();
        sendWorkbenchControl({ type: "text", text: ev.key });
        recordStep({ type: "text", text: ev.key });
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Workbench Side-Panel Tabs
  // ---------------------------------------------------------------------------

  function activateTab(tabId) {
    let target = tabId;
    if (target === "automation" && !hasScope("control")) {
      target = "apps";
    }
    if (target === "inspect" && !hasAnyScope(["inspect", "root"])) {
      target = "apps";
    }
    state.activeTab = target;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-tab") === target);
    });
    ["apps", "identity", "camera", "automation", "snapshots", "inspect"].forEach((id) => {
      el("tab-" + id).hidden = id !== target;
    });
    if (!state.activeInstance) {
      return;
    }
    if (target === "apps") {
      refreshAppsTab();
    } else if (target === "identity") {
      refreshIdentityTab();
    } else if (target === "camera") {
      refreshCameraTab();
    } else if (target === "automation") {
      renderAutomationSteps();
      if (!el("auto-script-editor").value.trim()) {
        el("auto-script-editor").value = generateAutomationScript(state.recordedSteps);
      }
    } else if (target === "snapshots") {
      refreshSnapshotsTab();
    } else if (target === "inspect") {
      refreshInspectTab();
    }
  }

  // -- Apps Tab --
  function renderAppsTable() {
    const inst = state.activeInstance;
    const tbody = el("apps-table-body");
    clearNode(tbody);
    const q = el("apps-search-input").value.trim().toLowerCase();
    state.appsPackages
      .filter((p) => !q || String(p.package || "").toLowerCase().includes(q))
      .forEach((p) => {
        const tr = document.createElement("tr");
        const tdPkg = document.createElement("td");
        tdPkg.className = "mono";
        tdPkg.textContent = p.package || "";
        const tdVer = document.createElement("td");
        tdVer.textContent = p.versionName || String(p.versionCode || "");
        const tdUid = document.createElement("td");
        tdUid.className = "mono";
        tdUid.textContent = p.uid !== undefined ? String(p.uid) : "";
        const tdAct = document.createElement("td");
        if (hasScope("control")) {
          const grp = document.createElement("div");
          grp.className = "toolbar-group";
          const launchBtn = document.createElement("button");
          launchBtn.type = "button";
          launchBtn.className = "btn-sm";
          launchBtn.textContent = "Launch";
          launchBtn.addEventListener("click", async () => {
            try {
              await api.callTool("xenoid_app_launch", {
                instance: inst,
                component: p.launchComponent || p.package,
              });
              toast("Launched " + p.package, "ok");
            } catch (err) {
              toast("Launch failed: " + err.message, "error");
            }
          });
          const stopBtn = document.createElement("button");
          stopBtn.type = "button";
          stopBtn.className = "btn-sm";
          stopBtn.textContent = "Stop";
          stopBtn.addEventListener("click", async () => {
            try {
              await api.callTool("xenoid_app_stop", { instance: inst, package: p.package });
              toast("Force-stopped " + p.package, "ok");
            } catch (err) {
              toast("Stop failed: " + err.message, "error");
            }
          });
          const clearBtn = document.createElement("button");
          clearBtn.type = "button";
          clearBtn.className = "btn-sm";
          clearBtn.textContent = "Clear";
          clearBtn.addEventListener("click", async () => {
            try {
              await api.callTool("xenoid_app_clear", { instance: inst, package: p.package });
              toast("Cleared data for " + p.package, "ok");
            } catch (err) {
              toast("Clear failed: " + err.message, "error");
            }
          });
          const rmBtn = document.createElement("button");
          rmBtn.type = "button";
          rmBtn.className = "btn-sm btn-danger";
          rmBtn.textContent = "Uninstall";
          rmBtn.addEventListener("click", async () => {
            try {
              await api.callTool("xenoid_app_uninstall", { instance: inst, package: p.package });
              toast("Uninstalled " + p.package, "ok");
              refreshAppsTab();
            } catch (err) {
              toast("Uninstall failed: " + err.message, "error");
            }
          });
          grp.appendChild(launchBtn);
          grp.appendChild(stopBtn);
          grp.appendChild(clearBtn);
          grp.appendChild(rmBtn);
          tdAct.appendChild(grp);
        }
        tr.appendChild(tdPkg);
        tr.appendChild(tdVer);
        tr.appendChild(tdUid);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
  }

  async function refreshAppsTab() {
    const inst = state.activeInstance;
    const tbody = el("apps-table-body");
    clearNode(tbody);
    const filter = el("apps-filter-select").value;
    try {
      const res = await api.callTool("xenoid_app_list", { instance: inst, filter });
      state.appsPackages = Array.isArray(res && res.packages) ? res.packages : [];
      renderAppsTable();
    } catch (err) {
      state.appsPackages = [];
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "Package list unavailable: " + err.message;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  async function uploadApkFile(file) {
    if (!file || !state.activeInstance) {
      return;
    }
    const bar = el("apk-upload-progress");
    const status = el("apk-upload-status");
    bar.hidden = false;
    bar.value = 0;
    status.textContent = "Uploading " + file.name + "...";
    try {
      await api.uploadBinary(
        "/v1/instances/" + encodeURIComponent(state.activeInstance) + "/apk",
        file,
        (pct) => {
          bar.value = pct;
          status.textContent = "Uploading " + pct + "%";
        }
      );
      status.textContent = "Installed " + file.name;
      toast("APK installed: " + file.name, "ok");
      refreshAppsTab();
    } catch (err) {
      status.textContent = "Failed: " + err.message;
      toast("APK install failed: " + err.message, "error");
    } finally {
      bar.hidden = true;
    }
  }

  // -- Identity & Network Tab --
  async function refreshIdentityTab() {
    const inst = state.activeInstance;
    let activeCountry = "";
    try {
      const loc = await api.callTool("xenoid_location_status", { instance: inst });
      const sum = el("location-summary");
      clearNode(sum);
      activeCountry = (loc && loc.host && (loc.host.activeCountry || loc.host.desiredCountry)) || "";
      const b1 = document.createElement("span");
      b1.className = "badge badge-ok";
      b1.textContent = "Country: " + (activeCountry || "unset");
      sum.appendChild(b1);
      if (loc && loc.host && loc.host.gnss) {
        el("gps-lat-input").value = loc.host.gnss.latitude;
        el("gps-lon-input").value = loc.host.gnss.longitude;
        el("gps-alt-input").value = loc.host.gnss.altitudeM;
        el("gps-acc-input").value = loc.host.gnss.accuracyM;
      }
    } catch (_err) {
      // ignore
    }

    const grid = el("country-cards-grid");
    clearNode(grid);
    state.countries.forEach((c) => {
      const code = c.code || c.countryCode || c.country || "";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "country-card" + (code === activeCountry ? " is-active" : "");
      btn.disabled = !hasScope("control");
      const title = document.createElement("span");
      title.className = "country-code";
      title.textContent = code + (c.name ? " " + c.name : "");
      const meta = document.createElement("span");
      meta.className = "country-meta";
      meta.textContent = [c.carrier || c.operatorName, c.timezone].filter(Boolean).join(" | ");
      btn.appendChild(title);
      btn.appendChild(meta);
      btn.addEventListener("click", async () => {
        try {
          toast("Switching " + inst + " to " + code + "...", "info");
          await api.callTool("xenoid_location_set", { instance: inst, countryCode: code });
          toast("Country updated to " + code, "ok");
          refreshIdentityTab();
        } catch (err) {
          toast("Country switch failed: " + err.message, "error");
        }
      });
      grid.appendChild(btn);
    });

    try {
      const px = await api.callTool("xenoid_proxy_status", { instance: inst });
      const badge = el("proxy-status-badge");
      if (px && px.enabled) {
        badge.className = "badge " + (px.healthy === false ? "badge-danger" : "badge-ok");
        badge.textContent = px.selectedNode ? "On: " + px.selectedNode : "Enabled";
      } else {
        badge.className = "badge";
        badge.textContent = "Disabled";
      }
      const sel = el("proxy-node-select");
      clearNode(sel);
      const nodes = Array.isArray(px && px.nodes) ? px.nodes : [];
      nodes.forEach((n) => {
        const name = typeof n === "string" ? n : n.name || "";
        if (!name) {
          return;
        }
        const opt = document.createElement("option");
        opt.value = name;
        opt.textContent = name;
        if (px.selectedNode === name) {
          opt.selected = true;
        }
        sel.appendChild(opt);
      });
    } catch (_err) {
      el("proxy-status-badge").textContent = "Unavailable";
    }

    try {
      const dev = await api.callTool("xenoid_device_collect", { instance: inst });
      el("device-identity-summary").textContent = JSON.stringify(dev, null, 2);
    } catch (err) {
      el("device-identity-summary").textContent = "Identity summary unavailable: " + err.message;
    }
  }

  // -- Camera Tab --
  async function refreshCameraTab() {
    const inst = state.activeInstance;
    try {
      const res = await api.callTool("xenoid_camera_status", { instance: inst });
      el("camera-status-output").textContent = JSON.stringify(res, null, 2);
      const mode = (res && res.mode) || "naturalized";
      el("camera-status-badge").textContent = "Mode: " + mode;
      el("camera-mode-naturalized").classList.toggle("btn-active", mode === "naturalized");
      el("camera-mode-faithful").classList.toggle("btn-active", mode === "faithful");
    } catch (err) {
      el("camera-status-output").textContent = "Camera status unavailable: " + err.message;
    }
  }

  async function uploadCameraMedia(kind, file) {
    if (!file || !state.activeInstance) {
      return;
    }
    const bar = el("camera-" + kind + "-progress");
    bar.hidden = false;
    bar.value = 0;
    try {
      await api.uploadBinary(
        "/v1/instances/" + encodeURIComponent(state.activeInstance) + "/camera/" + kind,
        file,
        (pct) => {
          bar.value = pct;
        }
      );
      toast("Uploaded camera " + kind + " source", "ok");
      refreshCameraTab();
    } catch (err) {
      toast("Camera upload failed: " + err.message, "error");
    } finally {
      bar.hidden = true;
    }
  }

  // -- Automation Tab --
  function renderAutomationSteps() {
    const list = el("auto-steps-list");
    clearNode(list);
    if (state.recordedSteps.length === 0) {
      const empty = document.createElement("div");
      empty.className = "tile-app-label";
      empty.textContent = "No steps recorded yet. Toggle Record Actions and interact with the device screen.";
      list.appendChild(empty);
      return;
    }
    state.recordedSteps.forEach((step, idx) => {
      const row = document.createElement("div");
      row.className = "step-row";
      const label = document.createElement("span");
      label.className = "mono";
      label.textContent = idx + 1 + ". " + step.type + " " + JSON.stringify(step);
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn-sm";
      rmBtn.textContent = "Remove";
      rmBtn.addEventListener("click", () => {
        state.recordedSteps.splice(idx, 1);
        renderAutomationSteps();
        el("auto-script-editor").value = generateAutomationScript(state.recordedSteps);
      });
      row.appendChild(label);
      row.appendChild(rmBtn);
      list.appendChild(row);
    });
  }

  function stopJobPoll() {
    if (state.activeJobTimer) {
      clearInterval(state.activeJobTimer);
      state.activeJobTimer = null;
    }
  }

  async function startAutomationJob() {
    const inst = state.activeInstance;
    const name = el("auto-job-name").value.trim() || "console-task.js";
    const timeoutMs = Math.max(1000, Math.min(1800000, Number(el("auto-job-timeout").value) || 60000));
    const script = el("auto-script-editor").value;
    if (!script.trim()) {
      toast("Automation script is empty.", "error");
      return;
    }
    stopJobPoll();
    el("auto-job-badge").textContent = "Submitting...";
    try {
      const created = await api.restJson(
        "POST",
        "/v1/instances/" + encodeURIComponent(inst) + "/automation/jobs",
        { name, script, timeoutMs }
      );
      state.activeJobId = created.jobId || "";
      el("auto-cancel-job-btn").disabled = !state.activeJobId;
      el("auto-job-badge").textContent = created.status || "running";
      el("auto-job-log").textContent = JSON.stringify(created, null, 2);
      if (state.activeJobId && created.status === "running") {
        let jobPollInFlight = false;
        state.activeJobTimer = setInterval(async () => {
          if (jobPollInFlight || (typeof document !== "undefined" && document.hidden)) {
            return;
          }
          jobPollInFlight = true;
          try {
            const job = await api.restJson(
              "GET",
              "/v1/instances/" +
                encodeURIComponent(inst) +
                "/automation/jobs/" +
                encodeURIComponent(state.activeJobId)
            );
            el("auto-job-badge").textContent = job.status || "unknown";
            el("auto-job-log").textContent = JSON.stringify(job, null, 2);
            if (job.status && job.status !== "running") {
              stopJobPoll();
              el("auto-cancel-job-btn").disabled = true;
            }
          } catch (_err) {
            stopJobPoll();
          } finally {
            jobPollInFlight = false;
          }
        }, 1200);
      }
    } catch (err) {
      el("auto-job-badge").textContent = "Failed";
      el("auto-job-log").textContent = "Job submission failed: " + err.message;
      toast("Automation job failed: " + err.message, "error");
    }
  }

  // -- Snapshots Tab --
  async function refreshSnapshotsTab() {
    const inst = state.activeInstance;
    const tbody = el("snap-table-body");
    clearNode(tbody);
    try {
      const res = await api.callTool("xenoid_snapshot_list", { instance: inst });
      const snaps = Array.isArray(res && res.snapshots) ? res.snapshots : [];
      snaps.forEach((s) => {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        tdName.className = "mono";
        tdName.textContent = s.name || "";
        const tdCreated = document.createElement("td");
        tdCreated.textContent = s.createdAt || "";
        const tdSize = document.createElement("td");
        tdSize.className = "mono";
        tdSize.textContent =
          typeof s.allocatedBytes === "number"
            ? Math.round(s.allocatedBytes / (1024 * 1024)) + " MiB"
            : "--";
        const tdCountry = document.createElement("td");
        tdCountry.textContent = s.countryCode || "--";
        const tdAct = document.createElement("td");
        const grp = document.createElement("div");
        grp.className = "toolbar-group";
        if (hasScope("control")) {
          const restoreBtn = document.createElement("button");
          restoreBtn.type = "button";
          restoreBtn.className = "btn-sm";
          restoreBtn.textContent = "Restore";
          restoreBtn.addEventListener("click", async () => {
            try {
              toast("Restoring snapshot " + s.name + "...", "info");
              await api.callTool("xenoid_snapshot_restore", { instance: inst, name: s.name });
              toast("Restored " + s.name, "ok");
            } catch (err) {
              toast("Restore failed: " + err.message, "error");
            }
          });
          grp.appendChild(restoreBtn);
        }
        if (hasScope("admin")) {
          const cloneBtn = document.createElement("button");
          cloneBtn.type = "button";
          cloneBtn.className = "btn-sm btn-primary";
          cloneBtn.textContent = "Clone";
          cloneBtn.addEventListener("click", () => openCloneModal(inst, s.name));
          grp.appendChild(cloneBtn);
        }
        if (hasScope("control")) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn-sm btn-danger";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            try {
              await api.callTool("xenoid_snapshot_delete", { instance: inst, name: s.name });
              toast("Deleted snapshot " + s.name, "ok");
              refreshSnapshotsTab();
            } catch (err) {
              toast("Delete failed: " + err.message, "error");
            }
          });
          grp.appendChild(delBtn);
        }
        tdAct.appendChild(grp);
        tr.appendChild(tdName);
        tr.appendChild(tdCreated);
        tr.appendChild(tdSize);
        tr.appendChild(tdCountry);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
    } catch (err) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = "Snapshots unavailable: " + err.message;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  function openCloneModal(sourceInstance, snapshotName) {
    let nameInput;
    let keepCheckbox;
    openModal(
      snapshotName ? "Clone from Snapshot " + snapshotName : "Create or Clone Instance",
      (body) => {
        const f1 = document.createElement("div");
        f1.className = "form-field";
        const l1 = document.createElement("label");
        l1.textContent = "New Instance Name";
        nameInput = document.createElement("input");
        nameInput.type = "text";
        nameInput.placeholder = "phone-clone-1";
        f1.appendChild(l1);
        f1.appendChild(nameInput);
        body.appendChild(f1);

        if (sourceInstance) {
          const info = document.createElement("div");
          info.className = "tile-app-label";
          info.textContent =
            "Source: " + sourceInstance + (snapshotName ? " (snapshot " + snapshotName + ")" : "");
          body.appendChild(info);

          const wrap = document.createElement("label");
          wrap.className = "radio-label";
          keepCheckbox = document.createElement("input");
          keepCheckbox.type = "checkbox";
          const txt = document.createElement("span");
          txt.textContent = "Keep source device identity (unchecked regenerates fresh identity)";
          wrap.appendChild(keepCheckbox);
          wrap.appendChild(txt);
          body.appendChild(wrap);
        }
      },
      async () => {
        const newName = nameInput.value.trim();
        if (!newName) {
          toast("Instance name is required.", "error");
          return;
        }
        const payload = { name: newName };
        if (sourceInstance) {
          payload.fromInstance = sourceInstance;
          payload.cloneData = true;
          if (snapshotName) {
            payload.fromSnapshot = snapshotName;
          }
          payload.keepDeviceIdentity = Boolean(keepCheckbox && keepCheckbox.checked);
        }
        try {
          await api.restJson("POST", "/v1/instances", payload);
          toast("Instance created: " + newName, "ok");
          closeModal();
          refreshFleetTelemetry();
        } catch (err) {
          toast("Create/clone failed: " + err.message, "error");
        }
      },
      sourceInstance ? "Clone Instance" : "Create Instance"
    );
  }

  // -- Dev & Inspect Tab --
  async function refreshInspectTab() {
    refreshFridaStatus();
    refreshPcapStatus();
  }

  async function fetchUiHierarchy() {
    const inst = state.activeInstance;
    let data = null;
    try {
      data = await api.restJson(
        "GET",
        "/v1/instances/" + encodeURIComponent(inst) + "/ui/hierarchy"
      );
    } catch (err) {
      if (err.status === 404) {
        data = await api.callTool("xenoid_ui_dump", { instance: inst });
      } else {
        throw err;
      }
    }
    state.uiHierarchy = data;
    state.uiHoveredNode = null;
    state.uiSelectedNode = null;
    renderUiTree();
    renderUiOverlay();
  }

  function renderUiTree() {
    const container = el("ui-tree-container");
    clearNode(container);
    const root = state.uiHierarchy && state.uiHierarchy.root;
    if (!root) {
      container.textContent = "No active window hierarchy.";
      return;
    }
    function appendNode(node, depth) {
      const row = document.createElement("div");
      row.className = "ui-tree-row";
      if (state.uiSelectedNode === node) {
        row.classList.add("is-selected");
      }
      const indent = "  ".repeat(Math.min(depth, 16));
      const shortClass = String(node.class || "Node").split(".").pop();
      const label = [
        shortClass,
        node.id ? "#" + node.id : "",
        node.text ? JSON.stringify(node.text) : "",
        node.desc ? "desc=" + JSON.stringify(node.desc) : "",
        Array.isArray(node.bounds) ? "[" + node.bounds.join(",") + "]" : "",
      ]
        .filter(Boolean)
        .join(" ");
      row.textContent = indent + label;
      row.addEventListener("click", () => {
        selectUiNode(node);
      });
      container.appendChild(row);
      if (Array.isArray(node.children)) {
        for (let i = 0; i < node.children.length; i += 1) {
          appendNode(node.children[i], depth + 1);
        }
      }
    }
    appendNode(root, 0);
  }

  function selectUiNode(node) {
    state.uiSelectedNode = node;
    const sel = buildUiSelector(node);
    const info = el("ui-selected-info");
    if (!node) {
      info.textContent = "Hover over screen or select a node to inspect bounds and selector.";
      el("ui-copy-selector-btn").disabled = true;
      el("ui-insert-auto-btn").disabled = true;
    } else {
      info.textContent =
        "Selector: " +
        JSON.stringify(sel) +
        " | class=" +
        (node.class || "") +
        " | bounds=" +
        JSON.stringify(node.bounds || []);
      el("ui-copy-selector-btn").disabled = !sel;
      el("ui-insert-auto-btn").disabled = !sel || !hasScope("control");
    }
    renderUiTree();
    renderUiOverlay();
  }

  function renderUiOverlay() {
    const overlay = el("wb-overlay-canvas");
    const ctx = overlay.getContext("2d");
    ctx.clearRect(0, 0, overlay.width, overlay.height);
    if (!state.uiOverlayEnabled && !state.uiSelectedNode) {
      return;
    }
    const hier = state.uiHierarchy;
    const hw = (hier && hier.width) || overlay.width || 1440;
    const hh = (hier && hier.height) || overlay.height || 3120;
    const sx = overlay.width / Math.max(1, hw);
    const sy = overlay.height / Math.max(1, hh);

    function drawBox(node, stroke, fill) {
      if (!node || !Array.isArray(node.bounds) || node.bounds.length !== 4) {
        return;
      }
      const x = node.bounds[0] * sx;
      const y = node.bounds[1] * sy;
      const w = (node.bounds[2] - node.bounds[0]) * sx;
      const h = (node.bounds[3] - node.bounds[1]) * sy;
      ctx.fillStyle = fill;
      ctx.fillRect(x, y, w, h);
      ctx.strokeStyle = stroke;
      ctx.lineWidth = Math.max(2, Math.round(overlay.width / 360));
      ctx.strokeRect(x, y, w, h);
    }

    if (state.uiHoveredNode) {
      drawBox(state.uiHoveredNode, "#f59e0b", "rgba(245, 158, 11, 0.14)");
    }
    if (state.uiSelectedNode) {
      drawBox(state.uiSelectedNode, "#3b82f6", "rgba(59, 130, 246, 0.22)");
    }
  }

  function setupUiOverlayHover() {
    const overlay = el("wb-overlay-canvas");
    overlay.addEventListener("pointermove", (ev) => {
      if (!state.uiOverlayEnabled || !state.uiHierarchy || !state.uiHierarchy.root) {
        return;
      }
      const hw = state.uiHierarchy.width || overlay.width || 1440;
      const hh = state.uiHierarchy.height || overlay.height || 3120;
      const pt = mapClientToCanvasCoords(overlay, ev.clientX, ev.clientY, hw, hh);
      const hit = hitTestUiNode(state.uiHierarchy.root, pt.x, pt.y);
      if (hit !== state.uiHoveredNode) {
        state.uiHoveredNode = hit;
        renderUiOverlay();
      }
    });
    overlay.addEventListener("click", (ev) => {
      if (!state.uiOverlayEnabled || !state.uiHierarchy || !state.uiHierarchy.root) {
        return;
      }
      const hw = state.uiHierarchy.width || overlay.width || 1440;
      const hh = state.uiHierarchy.height || overlay.height || 3120;
      const pt = mapClientToCanvasCoords(overlay, ev.clientX, ev.clientY, hw, hh);
      const hit = hitTestUiNode(state.uiHierarchy.root, pt.x, pt.y);
      if (hit) {
        selectUiNode(hit);
      }
    });
  }

  function stopLogcatPoll() {
    if (state.logcatPollTimer) {
      clearInterval(state.logcatPollTimer);
      state.logcatPollTimer = null;
      el("logcat-poll-btn").textContent = "Auto-Refresh: Off";
      el("logcat-poll-btn").classList.remove("btn-active");
    }
  }

  let logcatInFlight = false;
  async function fetchLogcat() {
    if (logcatInFlight) {
      return;
    }
    logcatInFlight = true;
    const inst = state.activeInstance;
    const args = {
      instance: inst,
      level: el("logcat-level-select").value,
      lines: Math.max(10, Math.min(2000, Number(el("logcat-lines-input").value) || 200)),
    };
    const pkg = el("logcat-pkg-input").value.trim();
    const tag = el("logcat-tag-input").value.trim();
    if (pkg) {
      args.package = pkg;
    }
    if (tag) {
      args.tag = tag;
    }
    try {
      const res = await api.callTool("xenoid_logcat", args);
      if (Array.isArray(res && res.lines)) {
        el("logcat-output").textContent = res.lines.join("\n") || "(empty)";
      } else if (typeof (res && res.output) === "string") {
        el("logcat-output").textContent = res.output || "(empty)";
      } else {
        el("logcat-output").textContent = JSON.stringify(res, null, 2);
      }
    } catch (err) {
      el("logcat-output").textContent = "Logcat failed: " + err.message;
    } finally {
      logcatInFlight = false;
    }
  }

  async function refreshFridaStatus() {
    try {
      const res = await api.callTool("xenoid_frida_status", { instance: state.activeInstance });
      const badge = el("frida-status-badge");
      const running = Boolean(res && (res.running || res.active));
      badge.className = "badge " + (running ? "badge-warn" : "badge-ok");
      badge.textContent = running ? "Running" : "Stopped";
    } catch (_err) {
      el("frida-status-badge").textContent = "Unavailable";
    }
  }

  async function refreshPcapStatus() {
    try {
      const res = await api.callTool("xenoid_capture_status", { instance: state.activeInstance });
      const badge = el("pcap-status-badge");
      const active = Boolean(res && (res.active || res.running));
      badge.className = "badge " + (active ? "badge-warn" : "");
      badge.textContent = active ? "Capturing" : "Idle";
    } catch (_err) {
      el("pcap-status-badge").textContent = "Idle";
    }
  }

  function wireDropzone(zoneId, fileInputId, onFile) {
    const zone = el(zoneId);
    const input = el(fileInputId);
    zone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      zone.classList.add("is-dragover");
    });
    zone.addEventListener("dragleave", () => {
      zone.classList.remove("is-dragover");
    });
    zone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      zone.classList.remove("is-dragover");
      const file = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
      if (file) {
        onFile(file);
      }
    });
    input.addEventListener("change", () => {
      const file = input.files && input.files[0];
      input.value = "";
      if (file) {
        onFile(file);
      }
    });
  }

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------------------------------------------------------------------------
  // Event Binding & Boot
  // ---------------------------------------------------------------------------

  function bindEvents() {
    el("auth-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const token = el("auth-token-input").value;
      const btn = el("auth-submit-btn");
      btn.disabled = true;
      try {
        await authenticate(token, true);
      } catch (err) {
        const box = el("auth-error");
        box.textContent = "Authentication failed: " + err.message;
        box.hidden = false;
      } finally {
        btn.disabled = false;
      }
    });

    el("sign-out-btn").addEventListener("click", () => signOut(""));
    el("nav-fleet-btn").addEventListener("click", () => showView("fleet"));
    el("nav-workbench-btn").addEventListener("click", () => showView("workbench"));
    el("wb-back-btn").addEventListener("click", () => showView("fleet"));
    el("create-instance-btn").addEventListener("click", () => openCloneModal("", ""));

    el("modal-close-btn").addEventListener("click", closeModal);
    el("modal-cancel-btn").addEventListener("click", closeModal);
    el("modal-confirm-btn").addEventListener("click", () => {
      if (typeof state.modalConfirmFn === "function") {
        state.modalConfirmFn();
      }
    });

    // Fleet controls
    el("fleet-search-input").addEventListener("input", (ev) => {
      state.search = ev.target.value;
      state.page = 1;
      renderFleetWall();
    });
    el("fleet-density-select").addEventListener("change", (ev) => {
      state.density = Number(ev.target.value) || 9;
      state.page = 1;
      renderFleetWall();
      refreshFleetTelemetry({ skipInventory: true });
    });
    el("fleet-prev-btn").addEventListener("click", () => {
      if (state.page > 1) {
        state.page -= 1;
        renderFleetWall();
        refreshFleetTelemetry({ skipInventory: true });
      }
    });
    el("fleet-next-btn").addEventListener("click", () => {
      state.page += 1;
      renderFleetWall();
      refreshFleetTelemetry({ skipInventory: true });
    });
    el("fleet-refresh-btn").addEventListener("click", () => refreshFleetTelemetry());

    el("sync-master-toggle").addEventListener("click", () => {
      state.syncMasterEnabled = !state.syncMasterEnabled;
      if (state.syncMasterEnabled && !state.syncMasterInstance && state.instances.length > 0) {
        state.syncMasterInstance = state.instances[0].instanceName;
        state.selectedInstances.add(state.syncMasterInstance);
      }
      updateWallTileUi();
    });

    el("fleet-select-page-btn").addEventListener("click", () => {
      const list = filteredInstances();
      const start = (state.page - 1) * state.density;
      list.slice(start, start + state.density).forEach((i) => {
        state.selectedInstances.add(i.instanceName);
      });
      updateWallTileUi();
    });

    el("fleet-clear-sel-btn").addEventListener("click", () => {
      state.selectedInstances.clear();
      updateWallTileUi();
    });

    el("fleet-batch-results-close").addEventListener("click", () => {
      el("fleet-batch-results").hidden = true;
    });

    // Batch actions
    el("batch-start-btn").addEventListener("click", () => {
      runFleetBatch("Start", (inst) => api.callTool("xenoid_up", { instance: inst, skipBuild: true }));
    });
    el("batch-stop-btn").addEventListener("click", () => {
      runFleetBatch("Stop", (inst) => api.callTool("xenoid_stop", { instance: inst }));
    });
    el("batch-apk-btn").addEventListener("click", () => el("batch-apk-file").click());
    el("batch-apk-file").addEventListener("change", (ev) => {
      const file = ev.target.files && ev.target.files[0];
      ev.target.value = "";
      if (file) {
        runFleetBatch("Install " + file.name, (inst) =>
          api.uploadBinary("/v1/instances/" + encodeURIComponent(inst) + "/apk", file)
        );
      }
    });
    el("batch-location-btn").addEventListener("click", () => {
      const country = el("batch-country-select").value;
      if (!country) {
        return;
      }
      runFleetBatch("Switch Country " + country, (inst) =>
        api.callTool("xenoid_location_set", { instance: inst, countryCode: country })
      );
    });
    el("batch-run-btn").addEventListener("click", () => {
      let editor;
      openModal(
        "Run Automation Task on Selected Fleet",
        (body) => {
          editor = document.createElement("textarea");
          editor.className = "code-editor";
          editor.value =
            el("auto-script-editor").value.trim() ||
            generateAutomationScript([{ type: "sleep", ms: 500 }]);
          body.appendChild(editor);
        },
        () => {
          const script = editor.value;
          closeModal();
          runFleetBatch("Run Task", (inst) =>
            api.restJson("POST", "/v1/instances/" + encodeURIComponent(inst) + "/automation/jobs", {
              name: "fleet-batch.js",
              script,
              timeoutMs: 60000,
            })
          );
        },
        "Run on Fleet"
      );
    });
    el("batch-snapshot-btn").addEventListener("click", () => {
      let snapName;
      let snapDesc;
      openModal(
        "Create Fleet Snapshot",
        (body) => {
          const f1 = document.createElement("div");
          f1.className = "form-field";
          const l1 = document.createElement("label");
          l1.textContent = "Snapshot Name";
          snapName = document.createElement("input");
          snapName.type = "text";
          snapName.placeholder = "checkpoint-1";
          f1.appendChild(l1);
          f1.appendChild(snapName);
          body.appendChild(f1);

          const f2 = document.createElement("div");
          f2.className = "form-field";
          const l2 = document.createElement("label");
          l2.textContent = "Description";
          snapDesc = document.createElement("input");
          snapDesc.type = "text";
          snapDesc.placeholder = "Fleet checkpoint";
          f2.appendChild(l2);
          f2.appendChild(snapDesc);
          body.appendChild(f2);
        },
        () => {
          const name = snapName.value.trim();
          if (!name) {
            toast("Snapshot name is required.", "error");
            return;
          }
          const description = snapDesc.value.trim();
          closeModal();
          runFleetBatch("Snapshot " + name, (inst) =>
            api.callTool("xenoid_snapshot_create", { instance: inst, name, description })
          );
        },
        "Create Snapshots"
      );
    });

    // Workbench stage controls
    el("wb-instance-select").addEventListener("change", (ev) => {
      if (ev.target.value) {
        mountWorkbench(ev.target.value);
      }
    });
    el("wb-quality-select").addEventListener("change", (ev) => {
      const preset = QUALITY_PRESETS[Number(ev.target.value)] || QUALITY_PRESETS[720];
      if (state.workbenchStream) {
        state.workbenchStream.updateConfig(preset);
      }
    });
    el("wb-audio-btn").addEventListener("click", () => {
      state.audioEnabled = !state.audioEnabled;
      el("wb-audio-btn").textContent = "Audio: " + (state.audioEnabled ? "On" : "Off");
      el("wb-audio-btn").classList.toggle("btn-active", state.audioEnabled);
      if (state.workbenchStream) {
        state.workbenchStream.updateConfig({ audio: state.audioEnabled });
      }
    });
    el("wb-idr-btn").addEventListener("click", () => {
      if (state.workbenchStream) {
        state.workbenchStream.requestIdr();
      }
    });
    el("wb-screenshot-btn").addEventListener("click", async () => {
      if (!state.activeInstance) {
        return;
      }
      try {
        const res = await api.restBlob(
          "/v1/instances/" +
            encodeURIComponent(state.activeInstance) +
            "/screenshot?maxSize=1440&format=png"
        );
        triggerBlobDownload(res.blob, state.activeInstance + "-screenshot.png");
      } catch (err) {
        toast("Screenshot failed: " + err.message, "error");
      }
    });
    el("wb-text-send-btn").addEventListener("click", () => {
      const inp = el("wb-text-input");
      const text = inp.value;
      if (!text) {
        return;
      }
      sendWorkbenchControl({ type: "text", text });
      recordStep({ type: "text", text });
      inp.value = "";
    });
    el("wb-paste-send-btn").addEventListener("click", async () => {
      if (!navigator.clipboard || !navigator.clipboard.readText) {
        toast("Clipboard read not available in this browser context.", "error");
        return;
      }
      try {
        const text = await navigator.clipboard.readText();
        if (text) {
          sendWorkbenchControl({ type: "text", text });
          recordStep({ type: "text", text });
          toast("Sent clipboard text", "ok");
        }
      } catch (err) {
        toast("Clipboard error: " + err.message, "error");
      }
    });
    document.querySelectorAll("[data-hw-key]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const keycode = Number(btn.getAttribute("data-hw-key"));
        const name = btn.getAttribute("data-hw-name") || "KEY_BACK";
        sendWorkbenchControl({ type: "key", keycode, name });
        recordStep({ type: "key", name });
      });
    });
    el("wb-pinch-in-btn").addEventListener("click", () => {
      if (!state.workbenchStream) {
        return;
      }
      sendWorkbenchControl({
        type: "pinch",
        cx: Math.round(state.workbenchStream.displayWidth / 2),
        cy: Math.round(state.workbenchStream.displayHeight / 2),
        startRadius: 280,
        endRadius: 90,
        durationMs: 260,
      });
    });
    el("wb-pinch-out-btn").addEventListener("click", () => {
      if (!state.workbenchStream) {
        return;
      }
      sendWorkbenchControl({
        type: "pinch",
        cx: Math.round(state.workbenchStream.displayWidth / 2),
        cy: Math.round(state.workbenchStream.displayHeight / 2),
        startRadius: 90,
        endRadius: 280,
        durationMs: 260,
      });
    });
    el("wb-up-btn").addEventListener("click", async () => {
      try {
        toast("Converging " + state.activeInstance + "...", "info");
        await api.callTool("xenoid_up", { instance: state.activeInstance, skipBuild: true });
        toast("Instance converged.", "ok");
      } catch (err) {
        toast("Converge failed: " + err.message, "error");
      }
    });

    // Side panel tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.getAttribute("data-tab")));
    });

    // Apps tab
    el("apk-choose-btn").addEventListener("click", () => el("apk-file-input").click());
    wireDropzone("apk-dropzone", "apk-file-input", uploadApkFile);
    el("apps-refresh-btn").addEventListener("click", refreshAppsTab);
    el("apps-filter-select").addEventListener("change", refreshAppsTab);
    el("apps-search-input").addEventListener("input", renderAppsTable);

    // Identity & Network tab
    el("location-refresh-btn").addEventListener("click", refreshIdentityTab);
    el("proxy-check-btn").addEventListener("click", async () => {
      try {
        const res = await api.callTool("xenoid_proxy_check", { instance: state.activeInstance });
        toast(res && res.ok ? "Proxy egress check passed" : "Proxy check failed", res && res.ok ? "ok" : "error");
        refreshIdentityTab();
      } catch (err) {
        toast("Proxy check failed: " + err.message, "error");
      }
    });
    el("proxy-on-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_proxy_on", { instance: state.activeInstance });
        toast("Proxy enabled", "ok");
        refreshIdentityTab();
      } catch (err) {
        toast("Proxy enable failed: " + err.message, "error");
      }
    });
    el("proxy-off-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_proxy_off", { instance: state.activeInstance });
        toast("Proxy disabled", "ok");
        refreshIdentityTab();
      } catch (err) {
        toast("Proxy disable failed: " + err.message, "error");
      }
    });
    el("proxy-clear-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_proxy_clear", { instance: state.activeInstance });
        toast("Proxy cleared", "ok");
        refreshIdentityTab();
      } catch (err) {
        toast("Proxy clear failed: " + err.message, "error");
      }
    });
    el("proxy-select-btn").addEventListener("click", async () => {
      const name = el("proxy-node-select").value;
      if (!name) {
        return;
      }
      try {
        await api.callTool("xenoid_proxy_select", { instance: state.activeInstance, name });
        toast("Selected node " + name, "ok");
        refreshIdentityTab();
      } catch (err) {
        toast("Node select failed: " + err.message, "error");
      }
    });
    el("proxy-import-btn").addEventListener("click", async () => {
      const source = el("proxy-source-input").value.trim();
      if (!source) {
        toast("Paste a proxy source first.", "error");
        return;
      }
      try {
        await api.restJson(
          "POST",
          "/v1/instances/" + encodeURIComponent(state.activeInstance) + "/proxy-source",
          { source }
        );
        el("proxy-source-input").value = "";
        toast("Proxy source imported", "ok");
        refreshIdentityTab();
      } catch (err) {
        toast("Proxy import failed: " + err.message, "error");
      }
    });
    el("proxy-file-btn").addEventListener("click", () => el("proxy-file-input").click());
    el("proxy-file-input").addEventListener("change", async (ev) => {
      const file = ev.target.files && ev.target.files[0];
      ev.target.value = "";
      if (file) {
        el("proxy-source-input").value = await file.text();
      }
    });
    el("gps-apply-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_location_set_coords", {
          instance: state.activeInstance,
          latitude: Number(el("gps-lat-input").value),
          longitude: Number(el("gps-lon-input").value),
          altitudeM: Number(el("gps-alt-input").value),
          accuracyM: Number(el("gps-acc-input").value),
        });
        toast("GPS coordinates updated", "ok");
      } catch (err) {
        toast("GPS update failed: " + err.message, "error");
      }
    });
    el("regen-confirm-checkbox").addEventListener("change", (ev) => {
      el("regen-execute-btn").disabled = !ev.target.checked;
    });
    el("regen-execute-btn").addEventListener("click", async () => {
      const modeInput = document.querySelector('input[name="google-id-mode"]:checked');
      const googleIdentityMode = modeInput ? modeInput.value : "offline-seeded";
      try {
        toast("Regenerating device identity (" + googleIdentityMode + ")...", "info");
        await api.callTool("xenoid_device_regenerate", {
          instance: state.activeInstance,
          googleIdentityMode,
        });
        el("regen-confirm-checkbox").checked = false;
        el("regen-execute-btn").disabled = true;
        toast("Device identity regenerated", "ok");
        refreshIdentityTab();
      } catch (err) {
        toast("Regeneration failed: " + err.message, "error");
      }
    });

    // Camera tab
    el("camera-refresh-btn").addEventListener("click", refreshCameraTab);
    el("camera-mode-naturalized").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_camera_settings", {
          instance: state.activeInstance,
          mode: "naturalized",
        });
        refreshCameraTab();
      } catch (err) {
        toast("Camera mode failed: " + err.message, "error");
      }
    });
    el("camera-mode-faithful").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_camera_settings", {
          instance: state.activeInstance,
          mode: "faithful",
        });
        refreshCameraTab();
      } catch (err) {
        toast("Camera mode failed: " + err.message, "error");
      }
    });
    el("camera-selftest-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_camera_self_test_start", { instance: state.activeInstance });
        toast("Camera self-test started", "info");
        setTimeout(refreshCameraTab, 2000);
      } catch (err) {
        toast("Camera self-test failed: " + err.message, "error");
      }
    });
    el("camera-photo-btn").addEventListener("click", () => el("camera-photo-input").click());
    el("camera-video-btn").addEventListener("click", () => el("camera-video-input").click());
    wireDropzone("camera-photo-dropzone", "camera-photo-input", (f) => uploadCameraMedia("photo", f));
    wireDropzone("camera-video-dropzone", "camera-video-input", (f) => uploadCameraMedia("video", f));
    el("camera-photo-clear-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_camera_clear", { instance: state.activeInstance, kind: "photo" });
        toast("Cleared camera photo source", "ok");
        refreshCameraTab();
      } catch (err) {
        toast("Clear failed: " + err.message, "error");
      }
    });
    el("camera-video-clear-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_camera_clear", { instance: state.activeInstance, kind: "video" });
        toast("Cleared camera video source", "ok");
        refreshCameraTab();
      } catch (err) {
        toast("Clear failed: " + err.message, "error");
      }
    });

    // Automation tab
    el("auto-record-btn").addEventListener("click", () => {
      state.recording = !state.recording;
      el("auto-record-btn").textContent = state.recording ? "Stop Recording" : "Record Actions";
      el("auto-record-btn").classList.toggle("btn-record-active", state.recording);
      toast(state.recording ? "Recording interactions on canvas" : "Recording stopped", "info");
    });
    el("auto-add-sleep-btn").addEventListener("click", () => {
      state.recordedSteps.push({ type: "sleep", ms: 1000 });
      renderAutomationSteps();
      el("auto-script-editor").value = generateAutomationScript(state.recordedSteps);
    });
    el("auto-clear-steps-btn").addEventListener("click", () => {
      state.recordedSteps = [];
      renderAutomationSteps();
      el("auto-script-editor").value = generateAutomationScript([]);
    });
    el("auto-run-job-btn").addEventListener("click", startAutomationJob);
    el("auto-cancel-job-btn").addEventListener("click", async () => {
      if (!state.activeJobId) {
        return;
      }
      try {
        const res = await api.restJson(
          "POST",
          "/v1/instances/" +
            encodeURIComponent(state.activeInstance) +
            "/automation/jobs/" +
            encodeURIComponent(state.activeJobId) +
            "/cancel"
        );
        el("auto-job-badge").textContent = res.status || "cancelled";
        el("auto-job-log").textContent = JSON.stringify(res, null, 2);
        el("auto-cancel-job-btn").disabled = true;
        stopJobPoll();
      } catch (err) {
        toast("Cancel failed: " + err.message, "error");
      }
    });
    el("auto-run-fleet-btn").addEventListener("click", () => {
      const script = el("auto-script-editor").value;
      const name = el("auto-job-name").value.trim() || "fleet-task.js";
      if (!script.trim()) {
        toast("Script is empty.", "error");
        return;
      }
      runFleetBatch("Run " + name, (inst) =>
        api.restJson("POST", "/v1/instances/" + encodeURIComponent(inst) + "/automation/jobs", {
          name,
          script,
          timeoutMs: 60000,
        })
      );
    });

    // Snapshots tab
    el("snap-refresh-btn").addEventListener("click", refreshSnapshotsTab);
    el("snap-create-btn").addEventListener("click", async () => {
      const name = el("snap-name-input").value.trim();
      const description = el("snap-desc-input").value.trim();
      if (!name) {
        toast("Snapshot name is required.", "error");
        return;
      }
      try {
        toast("Creating snapshot " + name + "...", "info");
        await api.callTool("xenoid_snapshot_create", {
          instance: state.activeInstance,
          name,
          description,
        });
        el("snap-name-input").value = "";
        el("snap-desc-input").value = "";
        toast("Snapshot created: " + name, "ok");
        refreshSnapshotsTab();
      } catch (err) {
        toast("Snapshot creation failed: " + err.message, "error");
      }
    });

    // Dev & Inspect tab
    el("ui-dump-btn").addEventListener("click", async () => {
      try {
        await fetchUiHierarchy();
        toast("UI hierarchy refreshed", "ok");
      } catch (err) {
        toast("UI hierarchy dump failed: " + err.message, "error");
      }
    });
    el("ui-overlay-toggle").addEventListener("click", () => {
      state.uiOverlayEnabled = !state.uiOverlayEnabled;
      el("ui-overlay-toggle").textContent =
        "Hover Overlay: " + (state.uiOverlayEnabled ? "On" : "Off");
      el("ui-overlay-toggle").classList.toggle("btn-active", state.uiOverlayEnabled);
      el("wb-overlay-canvas").classList.toggle("is-interactive", state.uiOverlayEnabled);
      renderUiOverlay();
    });
    el("ui-copy-selector-btn").addEventListener("click", async () => {
      const sel = buildUiSelector(state.uiSelectedNode);
      if (!sel) {
        return;
      }
      const text = JSON.stringify(sel);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        toast("Copied selector: " + text, "ok");
      }
    });
    el("ui-insert-auto-btn").addEventListener("click", () => {
      const sel = buildUiSelector(state.uiSelectedNode);
      if (!sel) {
        return;
      }
      state.recordedSteps.push({ type: "ui.tap", selector: sel });
      renderAutomationSteps();
      el("auto-script-editor").value = generateAutomationScript(state.recordedSteps);
      toast("Added ui.tap step to Automation", "ok");
    });

    el("logcat-fetch-btn").addEventListener("click", fetchLogcat);
    el("logcat-clear-btn").addEventListener("click", () => {
      el("logcat-output").textContent = "";
    });
    el("logcat-poll-btn").addEventListener("click", () => {
      if (state.logcatPollTimer) {
        stopLogcatPoll();
      } else {
        fetchLogcat();
        state.logcatPollTimer = setInterval(() => {
          if (typeof document !== "undefined" && document.hidden) {
            return;
          }
          fetchLogcat();
        }, 2500);
        el("logcat-poll-btn").textContent = "Auto-Refresh: On";
        el("logcat-poll-btn").classList.add("btn-active");
      }
    });

    el("frida-refresh-btn").addEventListener("click", refreshFridaStatus);
    el("frida-start-btn").addEventListener("click", async () => {
      const port = Number(el("frida-port-input").value) || 27042;
      try {
        await api.callTool("xenoid_frida_start", { instance: state.activeInstance, port });
        toast("Frida started on port " + port, "ok");
        refreshFridaStatus();
      } catch (err) {
        toast("Frida start failed: " + err.message, "error");
      }
    });
    el("frida-stop-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_frida_stop", { instance: state.activeInstance });
        toast("Frida stopped", "ok");
        refreshFridaStatus();
      } catch (err) {
        toast("Frida stop failed: " + err.message, "error");
      }
    });
    el("inspect-cleanup-btn").addEventListener("click", async () => {
      try {
        await api.callTool("xenoid_inspect_cleanup", { instance: state.activeInstance });
        toast("Inspection session cleaned up", "ok");
        refreshFridaStatus();
      } catch (err) {
        toast("Inspection cleanup failed: " + err.message, "error");
      }
    });

    el("pcap-status-btn").addEventListener("click", refreshPcapStatus);
    el("pcap-start-btn").addEventListener("click", async () => {
      const filter = el("pcap-filter-input").value.trim();
      const args = { instance: state.activeInstance };
      if (filter) {
        args.filter = filter;
      }
      try {
        await api.callTool("xenoid_capture_start", args);
        toast("PCAP capture started", "ok");
        refreshPcapStatus();
      } catch (err) {
        toast("PCAP start failed: " + err.message, "error");
      }
    });
    el("pcap-stop-download-btn").addEventListener("click", async () => {
      const inst = state.activeInstance;
      try {
        await api.callTool("xenoid_capture_stop", { instance: inst });
        const dl = await api.restBlob(
          "/v1/instances/" + encodeURIComponent(inst) + "/capture/download"
        );
        triggerBlobDownload(dl.blob, inst + "-capture.pcap");
        toast("PCAP capture downloaded", "ok");
        refreshPcapStatus();
      } catch (err) {
        toast("PCAP download failed: " + err.message, "error");
      }
    });

    setupWorkbenchCanvasInput();
    setupUiOverlayHover();
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      wallFallbackScheduler.resume();
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    let saved = "";
    try {
      saved = window.sessionStorage.getItem(SESSION_TOKEN_KEY) || "";
    } catch (_err) {
      saved = "";
    }
    if (saved) {
      authenticate(saved, false).catch(() => signOut(""));
    }
  });
})(globalThis);
