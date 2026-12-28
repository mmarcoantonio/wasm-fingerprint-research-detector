/* Executado antes dos scripts da página por Page.addScriptToEvaluateOnNewDocument. */
(() => {
  "use strict";
  if (globalThis.__statefulFingerprintProbeInstalled) return;
  globalThis.__statefulFingerprintProbeInstalled = true;

  const ENDPOINT = "/__tracking_fingerprint_event__";
  const WASM_ENDPOINT = "/__tracking_wasm_event__";
  const INTERNAL_ENDPOINTS = new Set([ENDPOINT, WASM_ENDPOINT]);
  const nativePerformanceNow = globalThis.performance && typeof performance.now === "function"
    ? performance.now.bind(performance) : null;
  const nativeDateNow = Date.now.bind(Date);
  const nativeFetch = typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;
  function monotonicNow() { return nativePerformanceNow ? nativePerformanceNow() : nativeDateNow(); }
  function epochNow() {
    if (nativePerformanceNow && globalThis.performance && Number.isFinite(performance.timeOrigin)) {
      return performance.timeOrigin + nativePerformanceNow();
    }
    return nativeDateNow();
  }
  const DOCUMENT_ID = (() => {
    try { return crypto.randomUUID(); } catch (_) { return `${Date.now()}-${Math.random()}`; }
  })();
  const API_NAMES = ["canvas", "webgl", "dom", "audio", "navigator", "screen", "storage", "network", "consistency"];
  const states = Object.fromEntries(API_NAMES.map((api) => [api, {
    counts: Object.create(null),
    origins: new Set(),
  }]));
  const canvasContexts = new WeakMap();
  const lastSignatures = new Map();
  const xhrTargets = new WeakMap();
  const wasmModules = new WeakMap();
  const wasmInstances = new WeakMap();
  const wasmMemories = new WeakMap();
  const byteSourceUrls = new WeakMap();
  const wasmStates = new Map();
  const wasmContextStack = [];
  const sinkState = {
    total_calls: 0,
    cross_origin_calls: 0,
    temporally_correlated_calls: 0,
    temporally_correlated_cross_origin_calls: 0,
    kinds: Object.create(null),
  };
  let eventSequence = 0;
  let wasmEventSequence = 0;
  let wasmModuleSequence = 0;
  let wasmLifecycleEventCount = 0;
  let lastSensitiveAt = null;
  let reportTimer = null;
  let wasmReportTimer = null;
  let wasmObserved = false;

  function state(api) { return states[api]; }

  function count(api, name, argument) {
    const apiState = state(api);
    if (!apiState) return;
    const key = argument === undefined ? name : `${name}:${String(argument)}`;
    apiState.counts[key] = (apiState.counts[key] || 0) + 1;
    lastSensitiveAt = monotonicNow();
    const moduleId = wasmContextStack[wasmContextStack.length - 1];
    if (moduleId) {
      const moduleState = ensureWasmState(moduleId);
      moduleState.causal_sensitive_calls += 1;
      moduleState.sensitive_families.add(api);
      moduleState.last_sensitive_at = lastSensitiveAt;
      moduleState.last_activity_at = lastSensitiveAt;
      scheduleWasmReport();
    }
    captureOrigin(apiState);
    scheduleReport();
  }

  function captureOrigin(apiState) {
    try {
      const urls = String(new Error().stack || "").match(/https?:\/\/[^\s)]+/g) || [];
      for (const rawUrl of urls.slice(0, 5)) {
        try { apiState.origins.add(new URL(rawUrl).origin); } catch (_) {}
      }
    } catch (_) {}
  }

  function markWrapper(wrapper) {
    try { Object.defineProperty(wrapper, "__statefulProbe", { value: true }); } catch (_) {}
  }

  function patchMethod(object, name, onCall) {
    if (!object) return;
    const original = object[name];
    if (typeof original !== "function" || original.__statefulProbe) return;
    function wrapped(...args) {
      try { onCall(args, this); } catch (_) {}
      return Reflect.apply(original, this, args);
    }
    try {
      markWrapper(wrapped);
      object[name] = wrapped;
    } catch (_) {}
  }

  function descriptorOwner(object, name) {
    let current = object;
    while (current) {
      if (Object.prototype.hasOwnProperty.call(current, name)) return current;
      current = Object.getPrototypeOf(current);
    }
    return null;
  }

  function patchGetter(object, name, onGet) {
    const owner = descriptorOwner(object, name);
    if (!owner) return;
    const descriptor = Object.getOwnPropertyDescriptor(owner, name);
    const original = descriptor && descriptor.get;
    if (typeof original !== "function" || original.__statefulProbe || !descriptor.configurable) return;
    function wrappedGet() {
      try { onGet(this); } catch (_) {}
      return Reflect.apply(original, this, []);
    }
    try {
      markWrapper(wrappedGet);
      Object.defineProperty(owner, name, { ...descriptor, get: wrappedGet });
    } catch (_) {}
  }

  function patchSetter(object, name, onSet) {
    const owner = descriptorOwner(object, name);
    if (!owner) return;
    const descriptor = Object.getOwnPropertyDescriptor(owner, name);
    const original = descriptor && descriptor.set;
    if (typeof original !== "function" || original.__statefulProbe || !descriptor.configurable) return;
    function wrappedSet(value) {
      try { onSet(value, this); } catch (_) {}
      return Reflect.apply(original, this, [value]);
    }
    try {
      markWrapper(wrappedSet);
      Object.defineProperty(owner, name, { ...descriptor, set: wrappedSet });
    } catch (_) {}
  }

  function patchConstructor(object, name, onConstruct) {
    if (!object) return;
    const Original = object[name];
    if (typeof Original !== "function" || Original.__statefulProbe) return;
    function Wrapped(...args) {
      try { onConstruct(args); } catch (_) {}
      if (!new.target) return Reflect.apply(Original, this, args);
      return Reflect.construct(Original, args, new.target === Wrapped ? Original : new.target);
    }
    try {
      markWrapper(Wrapped);
      Object.setPrototypeOf(Wrapped, Original);
      Wrapped.prototype = Original.prototype;
      object[name] = Wrapped;
    } catch (_) {}
  }

  function value(api, name) { return state(api).counts[name] || 0; }
  function keys(api, prefix) {
    return Object.keys(state(api).counts).filter((name) => name.startsWith(prefix));
  }
  function sum(api, names) {
    return names.reduce((total, name) => total + value(api, name), 0);
  }
  function sumPrefix(api, prefix) {
    return keys(api, prefix).reduce((total, name) => total + value(api, name), 0);
  }

  function targetKind(target) {
    try {
      if (!target || !target.isConnected) return "detached";
      if (target.hidden) return "hidden";
      const style = target.style;
      if (style && (style.display === "none" || style.visibility === "hidden")) return "hidden";
    } catch (_) {}
    return "connected";
  }

  function mediaQueryKind(query) {
    const text = String(query || "").toLowerCase();
    if (text.includes("resolution") || text.includes("device-pixel-ratio")) return "resolution";
    if (text.includes("color-gamut") || text.includes("monochrome") || /(^|[^-])color\s*:/.test(text)) return "color";
    if (text.includes("prefers-") || text.includes("forced-colors") || text.includes("inverted-colors")) return "preference";
    if (text.includes("pointer") || text.includes("hover")) return "input";
    if (text.includes("width") || text.includes("height") || text.includes("orientation")) return "viewport";
    return "other";
  }

  function permissionKind(args) {
    const name = args && args[0] && args[0].name;
    const allowed = new Set(["accelerometer", "camera", "geolocation", "gyroscope", "magnetometer", "microphone", "notifications"]);
    return allowed.has(name) ? name : "other";
  }

  function patch2D(context) {
    const proto = context && Object.getPrototypeOf(context);
    if (!proto || proto.__stateful2DPatched) return;
    try { Object.defineProperty(proto, "__stateful2DPatched", { value: true }); } catch (_) { return; }
    ["fillText", "strokeText", "fillRect", "strokeRect", "arc", "bezierCurveTo", "drawImage", "putImageData"].forEach((name) => {
      patchMethod(proto, name, () => count("canvas", `canvas.${name}`));
    });
    patchMethod(proto, "measureText", () => {
      count("canvas", "canvas.measureText");
      count("dom", "dom.font.canvas_measure");
    });
    patchMethod(proto, "getImageData", () => count("canvas", "canvas.getImageData"));
    patchSetter(proto, "font", () => count("dom", "dom.font.canvas_set"));
  }

  function patchWebGL(context) {
    const proto = context && Object.getPrototypeOf(context);
    if (!proto || proto.__statefulWebglPatched) return;
    try { Object.defineProperty(proto, "__statefulWebglPatched", { value: true }); } catch (_) { return; }
    patchMethod(proto, "getExtension", (args) => count("webgl", "webgl.getExtension", String(args[0] || "").slice(0, 80)));
    patchMethod(proto, "getSupportedExtensions", () => count("webgl", "webgl.getSupportedExtensions"));
    patchMethod(proto, "getShaderPrecisionFormat", () => count("webgl", "webgl.getShaderPrecisionFormat"));
    patchMethod(proto, "getParameter", (args) => count("webgl", "webgl.getParameter", Number(args[0])));
    patchMethod(proto, "readPixels", () => count("webgl", "webgl.readPixels"));
    ["createShader", "shaderSource", "compileShader", "createProgram", "linkProgram", "bufferData", "drawArrays", "drawElements"].forEach((name) => {
      patchMethod(proto, name, () => count("webgl", `webgl.${name}`));
    });
  }

  function canvasReadback(name, canvas) {
    const kind = canvasContexts.get(canvas) || "unknown";
    if (kind === "webgl" || kind === "webgl2" || kind === "experimental-webgl") {
      count("webgl", `webgl.${name}`);
    } else {
      count("canvas", `canvas.${name}`);
    }
  }

  function patchCanvasPrototype(prototype) {
    if (!prototype || prototype.__statefulCanvasPatched) return;
    try { Object.defineProperty(prototype, "__statefulCanvasPatched", { value: true }); } catch (_) { return; }
    const getContext = prototype.getContext;
    if (typeof getContext === "function" && !getContext.__statefulProbe) {
      function wrappedGetContext(...args) {
        const context = Reflect.apply(getContext, this, args);
        const type = String(args[0] || "").toLowerCase();
        try { canvasContexts.set(this, type); } catch (_) {}
        count("canvas", "canvas.getContext", type);
        if (type === "2d") patch2D(context);
        if (type === "webgl" || type === "webgl2" || type === "experimental-webgl") patchWebGL(context);
        return context;
      }
      try {
        markWrapper(wrappedGetContext);
        prototype.getContext = wrappedGetContext;
      } catch (_) {}
    }
    patchMethod(prototype, "toDataURL", (_, canvas) => canvasReadback("toDataURL", canvas));
    patchMethod(prototype, "toBlob", (_, canvas) => canvasReadback("toBlob", canvas));
    patchMethod(prototype, "convertToBlob", (_, canvas) => canvasReadback("convertToBlob", canvas));
  }

  function patchDOM() {
    const geometryMethods = [
      [globalThis.Element && Element.prototype, "getBoundingClientRect", "element_rect"],
      [globalThis.Element && Element.prototype, "getClientRects", "element_rects"],
      [globalThis.Range && Range.prototype, "getBoundingClientRect", "range_rect"],
      [globalThis.Range && Range.prototype, "getClientRects", "range_rects"],
      [globalThis.SVGGraphicsElement && SVGGraphicsElement.prototype, "getBBox", "svg_bbox"],
      [globalThis.SVGTextContentElement && SVGTextContentElement.prototype, "getComputedTextLength", "svg_text_length"],
    ];
    geometryMethods.forEach(([proto, method, event]) => {
      patchMethod(proto, method, (_, target) => count("dom", `dom.geometry.${event}`, targetKind(target)));
    });

    ["offsetWidth", "offsetHeight", "offsetLeft", "offsetTop"].forEach((name) => {
      patchGetter(globalThis.HTMLElement && HTMLElement.prototype, name, (target) => count("dom", `dom.geometry.${name}`, targetKind(target)));
    });
    ["clientWidth", "clientHeight", "scrollWidth", "scrollHeight"].forEach((name) => {
      patchGetter(globalThis.Element && Element.prototype, name, (target) => count("dom", `dom.geometry.${name}`, targetKind(target)));
    });

    const fontSet = globalThis.FontFaceSet && FontFaceSet.prototype;
    patchMethod(fontSet, "check", () => count("dom", "dom.font.check"));
    patchMethod(fontSet, "load", () => count("dom", "dom.font.load"));
    patchSetter(globalThis.CSSStyleDeclaration && CSSStyleDeclaration.prototype, "fontFamily", () => count("dom", "dom.font.family_set"));
  }

  function patchAudio() {
    patchConstructor(globalThis, "AudioContext", () => count("audio", "audio.context.online"));
    patchConstructor(globalThis, "OfflineAudioContext", () => count("audio", "audio.context.offline"));

    const base = globalThis.BaseAudioContext && BaseAudioContext.prototype;
    ["createOscillator", "createDynamicsCompressor", "createAnalyser", "createGain", "createBiquadFilter", "createPeriodicWave"].forEach((name) => {
      patchMethod(base, name, () => count("audio", `audio.graph.${name}`));
    });
    patchGetter(base, "sampleRate", () => count("audio", "audio.hardware.sampleRate"));

    const audioContext = globalThis.AudioContext && AudioContext.prototype;
    patchGetter(audioContext, "baseLatency", () => count("audio", "audio.hardware.baseLatency"));
    patchGetter(audioContext, "outputLatency", () => count("audio", "audio.hardware.outputLatency"));

    const destination = globalThis.AudioDestinationNode && AudioDestinationNode.prototype;
    patchGetter(destination, "maxChannelCount", () => count("audio", "audio.hardware.maxChannelCount"));
    patchGetter(destination, "channelCount", () => count("audio", "audio.hardware.channelCount"));

    patchMethod(globalThis.AudioNode && AudioNode.prototype, "connect", () => count("audio", "audio.graph.connect"));
    patchMethod(globalThis.OscillatorNode && OscillatorNode.prototype, "start", () => count("audio", "audio.graph.start"));
    patchMethod(globalThis.OfflineAudioContext && OfflineAudioContext.prototype, "startRendering", () => count("audio", "audio.render.offline"));
    patchMethod(globalThis.AudioBuffer && AudioBuffer.prototype, "getChannelData", () => count("audio", "audio.readback.getChannelData"));
    patchMethod(globalThis.AudioBuffer && AudioBuffer.prototype, "copyFromChannel", () => count("audio", "audio.readback.copyFromChannel"));
    ["getFloatFrequencyData", "getByteFrequencyData", "getFloatTimeDomainData", "getByteTimeDomainData"].forEach((name) => {
      patchMethod(globalThis.AnalyserNode && AnalyserNode.prototype, name, () => count("audio", `audio.readback.${name}`));
    });
  }

  function patchNavigator() {
    const navigatorObject = globalThis.navigator;
    if (!navigatorObject) return;
    const getters = {
      userAgent: "navigator.identity.userAgent",
      platform: "navigator.identity.platform",
      language: "navigator.locale.language",
      languages: "navigator.locale.languages",
      hardwareConcurrency: "navigator.hardware.cpuCores",
      deviceMemory: "navigator.hardware.deviceMemory",
      maxTouchPoints: "navigator.hardware.maxTouchPoints",
      cookieEnabled: "navigator.storage.cookieEnabled",
      pdfViewerEnabled: "navigator.feature.pdfViewerEnabled",
      userAgentData: "navigator.identity.userAgentData",
      mediaDevices: "navigator.hardware.mediaDevices",
      connection: "navigator.network.connection",
    };
    Object.entries(getters).forEach(([property, event]) => {
      patchGetter(navigatorObject, property, () => count("navigator", event));
    });

    const uaData = globalThis.NavigatorUAData && NavigatorUAData.prototype;
    ["brands", "mobile", "platform"].forEach((name) => {
      patchGetter(uaData, name, () => count("navigator", `navigator.identity.uaData.${name}`));
    });
    patchMethod(uaData, "getHighEntropyValues", (args) => {
      const allowed = new Set(["architecture", "bitness", "formFactors", "fullVersionList", "model", "platformVersion", "uaFullVersion", "wow64"]);
      const requested = Array.isArray(args[0]) ? args[0].slice(0, 20) : [];
      if (!requested.length) count("navigator", "navigator.identity.highEntropy", "empty");
      for (const hint of requested) count("navigator", "navigator.identity.highEntropy", allowed.has(hint) ? hint : "other");
    });

    patchMethod(globalThis.MediaDevices && MediaDevices.prototype, "enumerateDevices", () => count("navigator", "navigator.hardware.enumerateDevices"));
    patchMethod(globalThis.Permissions && Permissions.prototype, "query", (args) => count("navigator", "navigator.permissions.query", permissionKind(args)));
    patchMethod(globalThis.Navigator && Navigator.prototype, "getBattery", () => count("navigator", "navigator.hardware.getBattery"));
    patchMethod(globalThis.Geolocation && Geolocation.prototype, "getCurrentPosition", () => count("navigator", "navigator.location.getCurrentPosition"));
    patchMethod(globalThis.Geolocation && Geolocation.prototype, "watchPosition", () => count("navigator", "navigator.location.watchPosition"));

    const network = globalThis.NetworkInformation && NetworkInformation.prototype;
    ["downlink", "effectiveType", "rtt", "saveData"].forEach((name) => {
      patchGetter(network, name, () => count("navigator", `navigator.network.${name}`));
    });

    patchMethod(Date.prototype, "getTimezoneOffset", () => count("navigator", "navigator.locale.timezoneOffset"));
    const intlTypes = ["DateTimeFormat", "NumberFormat", "Collator", "PluralRules", "RelativeTimeFormat"];
    for (const type of intlTypes) {
      const Constructor = globalThis.Intl && Intl[type];
      patchMethod(Constructor && Constructor.prototype, "resolvedOptions", () => count("navigator", `navigator.locale.${type}.resolvedOptions`));
      patchMethod(Constructor, "supportedLocalesOf", (args) => {
        const requested = Array.isArray(args[0]) ? Math.min(args[0].length, 100) : 1;
        count("navigator", `navigator.locale.${type}.supportedLocalesOf`, requested);
      });
    }
  }

  function patchNetwork() {
    patchConstructor(globalThis, "RTCPeerConnection", () => count("network", "network.webrtc.peerConnection"));
    const peer = globalThis.RTCPeerConnection && RTCPeerConnection.prototype;
    ["createDataChannel", "createOffer", "setLocalDescription", "addIceCandidate"].forEach((name) => {
      patchMethod(peer, name, () => count("network", `network.webrtc.${name}`));
    });
    patchGetter(peer, "localDescription", () => count("network", "network.webrtc.localDescription"));
    patchGetter(globalThis.RTCPeerConnectionIceEvent && RTCPeerConnectionIceEvent.prototype, "candidate", () => count("network", "network.webrtc.candidateObject"));
    patchGetter(globalThis.RTCIceCandidate && RTCIceCandidate.prototype, "candidate", () => count("network", "network.webrtc.candidate"));
  }

  function patchScreen() {
    const screenObject = globalThis.screen;
    if (screenObject) {
      ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth"].forEach((name) => {
        patchGetter(screenObject, name, () => count("screen", `screen.${name}`));
      });
    }
    const orientation = globalThis.ScreenOrientation && ScreenOrientation.prototype;
    ["type", "angle"].forEach((name) => patchGetter(orientation, name, () => count("screen", `screen.orientation.${name}`)));

    ["devicePixelRatio", "innerWidth", "innerHeight", "outerWidth", "outerHeight"].forEach((name) => {
      patchGetter(globalThis, name, () => count("screen", `screen.window.${name}`));
    });
    const viewport = globalThis.VisualViewport && VisualViewport.prototype;
    ["width", "height", "scale"].forEach((name) => patchGetter(viewport, name, () => count("screen", `screen.visualViewport.${name}`)));
    patchMethod(globalThis, "matchMedia", (args) => count("screen", "screen.matchMedia", mediaQueryKind(args[0])));
  }

  function patchStorage() {
    patchGetter(globalThis, "localStorage", () => count("storage", "storage.local.access"));
    patchGetter(globalThis, "sessionStorage", () => count("storage", "storage.session.access"));
    patchGetter(globalThis, "indexedDB", () => count("storage", "storage.indexedDB.access"));
    patchGetter(globalThis.Document && Document.prototype, "cookie", () => count("storage", "storage.cookie.read"));
    patchSetter(globalThis.Document && Document.prototype, "cookie", () => count("storage", "storage.cookie.write"));

    ["getItem", "setItem", "removeItem", "clear", "key"].forEach((name) => {
      patchMethod(globalThis.Storage && Storage.prototype, name, () => count("storage", `storage.web.${name}`));
    });
    const idb = globalThis.IDBFactory && IDBFactory.prototype;
    ["open", "databases", "cmp"].forEach((name) => patchMethod(idb, name, () => count("storage", `storage.indexedDB.${name}`)));
  }

  function ensureWasmState(moduleId = "__global__") {
    if (!wasmStates.has(moduleId)) {
      wasmStates.set(moduleId, {
        module_id: moduleId,
        timer_calls: 0,
        atomics_calls: 0,
        worker_creations: 0,
        memory_grows: 0,
        shared_memory: false,
        import_calls: 0,
        causal_sensitive_calls: 0,
        sensitive_families: new Set(),
        import_names: new Set(),
        temporally_correlated_sinks: 0,
        temporally_correlated_cross_origin_sinks: 0,
        dropped_events: 0,
        last_activity_at: null,
        last_sensitive_at: null,
        last_signature: "",
      });
    }
    return wasmStates.get(moduleId);
  }

  function nextModuleId() {
    wasmModuleSequence += 1;
    return `wasm-${wasmModuleSequence}`;
  }

  function safeText(value, limit = 256) {
    return String(value == null ? "" : value).slice(0, limit);
  }

  function byteView(value) {
    try {
      if (value instanceof ArrayBuffer) return new Uint8Array(value);
      if (ArrayBuffer.isView(value)) {
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      }
    } catch (_) {}
    return null;
  }

  function sourceMetadata(source) {
    const view = byteView(source);
    let url = "";
    try {
      url = byteSourceUrls.get(source) || byteSourceUrls.get(source && source.buffer) || "";
    } catch (_) {}
    return {
      source: url ? "response-bytes" : "bytes",
      url: safeText(url, 4096),
      size: view ? view.byteLength : 0,
      bytes: view,
    };
  }

  function moduleInterface(module) {
    const sanitize = (entries) => entries.slice(0, 100).map((entry) => ({
      module: safeText(entry.module, 160),
      name: safeText(entry.name, 160),
      kind: safeText(entry.kind, 40),
    }));
    try {
      return {
        imports: sanitize(WebAssembly.Module.imports(module)),
        exports: sanitize(WebAssembly.Module.exports(module)),
      };
    } catch (_) {
      return { imports: [], exports: [] };
    }
  }

  function emitWasmEvent(eventType, moduleId, evidence = {}) {
    if (!nativeFetch || !globalThis.location) return;
    wasmObserved = true;
    if (eventType !== "runtime-summary") {
      if (wasmLifecycleEventCount >= 2000) {
        ensureWasmState("__global__").dropped_events += 1;
        scheduleWasmReport();
        return;
      }
      wasmLifecycleEventCount += 1;
    }
    wasmEventSequence += 1;
    const observedAt = monotonicNow();
    const payload = {
      event_schema_version: 1,
      visit_id: String(globalThis.__trackingVisitId || ""),
      document_id: DOCUMENT_ID,
      sequence: wasmEventSequence,
      observed_at_ms: Math.round(observedAt * 1000) / 1000,
      observed_at_epoch_ms: Math.round(epochNow() * 1000) / 1000,
      event_type: eventType,
      module_id: safeText(moduleId || "__global__", 128),
      page_url: location.href,
      frame_url: location.href,
      evidence,
    };
    try {
      nativeFetch(`${location.origin}${WASM_ENDPOINT}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        keepalive: true,
        credentials: "omit",
      }).catch(() => {});
    } catch (_) {}
  }

  async function emitDigest(moduleId, view, metadata) {
    if (!view || view.byteLength > 8 * 1024 * 1024 || !crypto.subtle) return;
    try {
      const digest = await crypto.subtle.digest("SHA-256", view);
      const sha256 = Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, "0")).join("");
      emitWasmEvent("module-metadata", moduleId, {
        source: metadata.source,
        url: metadata.url,
        size: metadata.size,
        sha256,
      });
    } catch (_) {}
  }

  function registerModule(module, metadata = {}, preferredId = "") {
    let moduleId = wasmModules.get(module);
    const isNew = !moduleId;
    if (!moduleId) {
      moduleId = preferredId || nextModuleId();
      wasmModules.set(module, moduleId);
    }
    const moduleState = ensureWasmState(moduleId);
    moduleState.last_activity_at = monotonicNow();
    if (!isNew && !metadata.bytes && !metadata.url) {
      scheduleWasmReport();
      return moduleId;
    }
    const interfaces = moduleInterface(module);
    emitWasmEvent("module-observed", moduleId, {
      source: safeText(metadata.source || "runtime", 80),
      url: safeText(metadata.url || "", 4096),
      size: Number.isFinite(metadata.size) ? metadata.size : 0,
      imports: interfaces.imports,
      exports: interfaces.exports,
    });
    if (metadata.bytes) emitDigest(moduleId, metadata.bytes, metadata);
    scheduleWasmReport();
    return moduleId;
  }

  function markWasmActivity(moduleId, eventType, evidence = {}) {
    const moduleState = ensureWasmState(moduleId || "__global__");
    moduleState.last_activity_at = monotonicNow();
    emitWasmEvent(eventType, moduleId, evidence);
    scheduleWasmReport();
  }

  function wrapImportObject(importObject, moduleId, NativeMemory) {
    if (!importObject || (typeof importObject !== "object" && typeof importObject !== "function")) {
      return importObject;
    }
    const namespaceCache = new WeakMap();
    const functionCache = new WeakMap();
    function wrapFunction(fn, namespace, name) {
      let wrapped = functionCache.get(fn);
      if (wrapped) return wrapped;
      wrapped = function(...args) {
        const moduleState = ensureWasmState(moduleId);
        moduleState.import_calls += 1;
        moduleState.import_names.add(`${safeText(namespace, 80)}.${safeText(name, 80)}`);
        moduleState.last_activity_at = monotonicNow();
        wasmContextStack.push(moduleId);
        try {
          return Reflect.apply(fn, this, args);
        } finally {
          wasmContextStack.pop();
          scheduleWasmReport();
        }
      };
      try {
        markWrapper(wrapped);
        Object.setPrototypeOf(wrapped, Object.getPrototypeOf(fn));
      } catch (_) {}
      functionCache.set(fn, wrapped);
      return wrapped;
    }
    function wrapNamespace(namespaceObject, namespace) {
      if (!namespaceObject || (typeof namespaceObject !== "object" && typeof namespaceObject !== "function")) {
        return namespaceObject;
      }
      if (namespaceCache.has(namespaceObject)) return namespaceCache.get(namespaceObject);
      const proxy = new Proxy(namespaceObject, {
        get(target, property, receiver) {
          const value = Reflect.get(target, property, receiver);
          const descriptor = Reflect.getOwnPropertyDescriptor(target, property);
          if (descriptor && !descriptor.configurable && "value" in descriptor && !descriptor.writable) {
            return value;
          }
          if (typeof value === "function") return wrapFunction(value, namespace, property);
          try {
            if (NativeMemory && value instanceof NativeMemory) wasmMemories.set(value, moduleId);
          } catch (_) {}
          return value;
        },
      });
      namespaceCache.set(namespaceObject, proxy);
      return proxy;
    }
    return new Proxy(importObject, {
      get(target, property, receiver) {
        const value = Reflect.get(target, property, receiver);
        const descriptor = Reflect.getOwnPropertyDescriptor(target, property);
        if (descriptor && !descriptor.configurable && "value" in descriptor && !descriptor.writable) {
          return value;
        }
        return wrapNamespace(value, property);
      },
    });
  }

  function observeStreamingSource(source) {
    Promise.resolve(source).then((response) => {
      try {
        if (response && response.url) byteSourceUrls.set(response, response.url);
      } catch (_) {}
    }).catch(() => {});
  }

  function patchResponseBytes() {
    const prototype = globalThis.Response && Response.prototype;
    if (!prototype || typeof prototype.arrayBuffer !== "function") return;
    const original = prototype.arrayBuffer;
    if (original.__statefulProbe) return;
    function wrappedArrayBuffer(...args) {
      const url = safeText(this && this.url, 4096);
      const result = Reflect.apply(original, this, args);
      Promise.resolve(result).then((buffer) => {
        try { if (buffer && url) byteSourceUrls.set(buffer, url); } catch (_) {}
      }).catch(() => {});
      return result;
    }
    try {
      markWrapper(wrappedArrayBuffer);
      prototype.arrayBuffer = wrappedArrayBuffer;
    } catch (_) {}
  }

  function patchWebAssembly() {
    const namespace = globalThis.WebAssembly;
    if (!namespace || namespace.__statefulProbe) return;
    const NativeModule = namespace.Module;
    const NativeInstance = namespace.Instance;
    const NativeMemory = namespace.Memory;
    const nativeCompile = namespace.compile;
    const nativeCompileStreaming = namespace.compileStreaming;
    const nativeInstantiate = namespace.instantiate;
    const nativeInstantiateStreaming = namespace.instantiateStreaming;

    if (typeof NativeModule === "function") {
      function WrappedModule(source) {
        if (!new.target) return Reflect.apply(NativeModule, this, [source]);
        const metadata = sourceMetadata(source);
        const module = Reflect.construct(NativeModule, [source], NativeModule);
        const moduleId = registerModule(module, { ...metadata, source: metadata.url ? "response-bytes" : "module-constructor" });
        markWasmActivity(moduleId, "compiled", { mechanism: "constructor" });
        return module;
      }
      try {
        markWrapper(WrappedModule);
        Object.setPrototypeOf(WrappedModule, NativeModule);
        WrappedModule.prototype = NativeModule.prototype;
        namespace.Module = WrappedModule;
      } catch (_) {}
    }

    if (typeof nativeCompile === "function") {
      async function wrappedCompile(source) {
        const metadata = sourceMetadata(source);
        const module = await Reflect.apply(nativeCompile, namespace, [source]);
        const moduleId = registerModule(module, { ...metadata, source: metadata.url ? "response-bytes" : "compile" });
        markWasmActivity(moduleId, "compiled", { mechanism: "compile" });
        return module;
      }
      try { markWrapper(wrappedCompile); namespace.compile = wrappedCompile; } catch (_) {}
    }

    if (typeof nativeCompileStreaming === "function") {
      async function wrappedCompileStreaming(source) {
        observeStreamingSource(source);
        const module = await Reflect.apply(nativeCompileStreaming, namespace, [source]);
        let url = "";
        try { url = safeText((await Promise.resolve(source)).url, 4096); } catch (_) {}
        const moduleId = registerModule(module, { source: "compile-streaming", url });
        markWasmActivity(moduleId, "compiled", { mechanism: "compileStreaming", url });
        return module;
      }
      try { markWrapper(wrappedCompileStreaming); namespace.compileStreaming = wrappedCompileStreaming; } catch (_) {}
    }

    if (typeof nativeInstantiate === "function") {
      async function wrappedInstantiate(source, importObject) {
        const isModule = source instanceof NativeModule;
        const provisionalId = isModule ? (wasmModules.get(source) || registerModule(source)) : nextModuleId();
        const metadata = isModule ? { source: "module" } : sourceMetadata(source);
        const wrappedImports = wrapImportObject(importObject, provisionalId, NativeMemory);
        markWasmActivity(provisionalId, "instantiate-start", { source: metadata.source, url: metadata.url || "" });
        const result = await Reflect.apply(nativeInstantiate, namespace, [source, wrappedImports]);
        const module = isModule ? source : result.module;
        const instance = isModule ? result : result.instance;
        const moduleId = registerModule(module, metadata, provisionalId);
        try { wasmInstances.set(instance, moduleId); } catch (_) {}
        markWasmActivity(moduleId, "instantiated", { mechanism: "instantiate" });
        return result;
      }
      try { markWrapper(wrappedInstantiate); namespace.instantiate = wrappedInstantiate; } catch (_) {}
    }

    if (typeof nativeInstantiateStreaming === "function") {
      async function wrappedInstantiateStreaming(source, importObject) {
        const provisionalId = nextModuleId();
        observeStreamingSource(source);
        const wrappedImports = wrapImportObject(importObject, provisionalId, NativeMemory);
        markWasmActivity(provisionalId, "instantiate-start", { source: "instantiate-streaming" });
        const result = await Reflect.apply(nativeInstantiateStreaming, namespace, [source, wrappedImports]);
        let url = "";
        try { url = safeText((await Promise.resolve(source)).url, 4096); } catch (_) {}
        const moduleId = registerModule(result.module, { source: "instantiate-streaming", url }, provisionalId);
        try { wasmInstances.set(result.instance, moduleId); } catch (_) {}
        markWasmActivity(moduleId, "instantiated", { mechanism: "instantiateStreaming", url });
        return result;
      }
      try { markWrapper(wrappedInstantiateStreaming); namespace.instantiateStreaming = wrappedInstantiateStreaming; } catch (_) {}
    }

    if (typeof NativeInstance === "function") {
      function WrappedInstance(module, importObject) {
        if (!new.target) return Reflect.apply(NativeInstance, this, [module, importObject]);
        const moduleId = wasmModules.get(module) || registerModule(module, { source: "instance-constructor" });
        const wrappedImports = wrapImportObject(importObject, moduleId, NativeMemory);
        const instance = Reflect.construct(NativeInstance, [module, wrappedImports], NativeInstance);
        wasmInstances.set(instance, moduleId);
        markWasmActivity(moduleId, "instance-created", { mechanism: "constructor" });
        return instance;
      }
      try {
        markWrapper(WrappedInstance);
        Object.setPrototypeOf(WrappedInstance, NativeInstance);
        WrappedInstance.prototype = NativeInstance.prototype;
        namespace.Instance = WrappedInstance;
      } catch (_) {}
    }

    if (typeof NativeMemory === "function") {
      function WrappedMemory(descriptor) {
        if (!new.target) return Reflect.apply(NativeMemory, this, [descriptor]);
        const memory = Reflect.construct(NativeMemory, [descriptor], NativeMemory);
        const moduleId = wasmContextStack[wasmContextStack.length - 1] || "__global__";
        wasmMemories.set(memory, moduleId);
        const moduleState = ensureWasmState(moduleId);
        moduleState.shared_memory = moduleState.shared_memory || Boolean(descriptor && descriptor.shared);
        markWasmActivity(moduleId, "memory-created", {
          initial: Number(descriptor && descriptor.initial) || 0,
          maximum: Number(descriptor && descriptor.maximum) || 0,
          shared: Boolean(descriptor && descriptor.shared),
        });
        return memory;
      }
      try {
        markWrapper(WrappedMemory);
        Object.setPrototypeOf(WrappedMemory, NativeMemory);
        WrappedMemory.prototype = NativeMemory.prototype;
        namespace.Memory = WrappedMemory;
      } catch (_) {}
      patchMethod(NativeMemory.prototype, "grow", (args, memory) => {
        const moduleId = wasmMemories.get(memory) || wasmContextStack[wasmContextStack.length - 1] || "__global__";
        const moduleState = ensureWasmState(moduleId);
        moduleState.memory_grows += 1;
        moduleState.last_activity_at = monotonicNow();
        if (moduleState.memory_grows <= 3) {
          emitWasmEvent("memory-grow", moduleId, { pages: Number(args[0]) || 0 });
        }
        scheduleWasmReport();
      });
    }

    try { Object.defineProperty(namespace, "__statefulProbe", { value: true }); } catch (_) {}
  }

  function recordTiming(kind) {
    if (!wasmObserved) return;
    const globalState = ensureWasmState("__global__");
    globalState.timer_calls += 1;
    const moduleId = wasmContextStack[wasmContextStack.length - 1];
    if (moduleId) {
      const moduleState = ensureWasmState(moduleId);
      moduleState.timer_calls += 1;
      moduleState.last_activity_at = monotonicNow();
    }
    scheduleWasmReport();
  }

  function patchTimingAndConcurrency() {
    patchMethod(globalThis.performance, "now", () => recordTiming("performance.now"));
    patchMethod(Date, "now", () => recordTiming("Date.now"));
    patchConstructor(globalThis, "SharedArrayBuffer", () => {
      const moduleId = wasmContextStack[wasmContextStack.length - 1] || "__global__";
      ensureWasmState(moduleId).shared_memory = true;
      if (wasmObserved) scheduleWasmReport();
    });
    ["add", "and", "compareExchange", "exchange", "load", "notify", "or", "store", "sub", "wait", "waitAsync", "wake", "xor"].forEach((name) => {
      patchMethod(globalThis.Atomics, name, () => {
        const globalState = ensureWasmState("__global__");
        globalState.atomics_calls += 1;
        const moduleId = wasmContextStack[wasmContextStack.length - 1];
        if (moduleId) ensureWasmState(moduleId).atomics_calls += 1;
        if (wasmObserved) scheduleWasmReport();
      });
    });
    ["Worker", "SharedWorker"].forEach((name) => {
      patchConstructor(globalThis, name, () => {
        ensureWasmState("__global__").worker_creations += 1;
        if (wasmObserved) scheduleWasmReport();
      });
    });
  }

  function wasmStateEvidence(moduleState) {
    return {
      timer_calls: moduleState.timer_calls,
      atomics_calls: moduleState.atomics_calls,
      worker_creations: moduleState.worker_creations,
      memory_grows: moduleState.memory_grows,
      shared_memory: moduleState.shared_memory,
      import_calls: moduleState.import_calls,
      causal_sensitive_calls: moduleState.causal_sensitive_calls,
      sensitive_families: Array.from(moduleState.sensitive_families).slice(0, 20),
      import_names: Array.from(moduleState.import_names).slice(0, 50),
      temporally_correlated_sinks: moduleState.temporally_correlated_sinks,
      temporally_correlated_cross_origin_sinks: moduleState.temporally_correlated_cross_origin_sinks,
      dropped_events: moduleState.dropped_events,
    };
  }

  function reportWasm() {
    wasmReportTimer = null;
    if (!wasmObserved) return;
    for (const [moduleId, moduleState] of wasmStates) {
      const evidence = wasmStateEvidence(moduleState);
      const signature = JSON.stringify(evidence);
      if (signature === moduleState.last_signature) continue;
      moduleState.last_signature = signature;
      emitWasmEvent("runtime-summary", moduleId, evidence);
    }
  }

  function scheduleWasmReport() {
    if (!wasmReportTimer) wasmReportTimer = setTimeout(reportWasm, 750);
  }

  function sinkTarget(value) {
    try {
      if (typeof value === "string" || value instanceof URL) return String(value);
      if (globalThis.Request && value instanceof Request) return value.url;
    } catch (_) {}
    return "";
  }

  function recordSink(kind, rawTarget) {
    const target = sinkTarget(rawTarget);
    try {
      const url = new URL(target, location.href);
      if (INTERNAL_ENDPOINTS.has(url.pathname) && url.origin === location.origin) return;
      const crossOrigin = url.origin !== location.origin;
      const now = monotonicNow();
      const temporallyCorrelated = lastSensitiveAt !== null && now - lastSensitiveAt <= 5000;
      sinkState.total_calls += 1;
      if (crossOrigin) sinkState.cross_origin_calls += 1;
      if (temporallyCorrelated) sinkState.temporally_correlated_calls += 1;
      if (temporallyCorrelated && crossOrigin) sinkState.temporally_correlated_cross_origin_calls += 1;
      sinkState.kinds[kind] = (sinkState.kinds[kind] || 0) + 1;
      if (wasmObserved) {
        for (const moduleState of wasmStates.values()) {
          const activity = Math.max(
            moduleState.last_activity_at == null ? -Infinity : moduleState.last_activity_at,
            moduleState.last_sensitive_at == null ? -Infinity : moduleState.last_sensitive_at,
          );
          if (now - activity <= 5000) {
            moduleState.temporally_correlated_sinks += 1;
            if (crossOrigin) moduleState.temporally_correlated_cross_origin_sinks += 1;
          }
        }
        scheduleWasmReport();
      }
      scheduleReport();
    } catch (_) {}
  }

  function patchSinks() {
    patchMethod(globalThis, "fetch", (args) => recordSink("fetch", args[0]));

    const xhr = globalThis.XMLHttpRequest && XMLHttpRequest.prototype;
    patchMethod(xhr, "open", (args, target) => {
      try { xhrTargets.set(target, args[1]); } catch (_) {}
    });
    patchMethod(xhr, "send", (_, target) => recordSink("xmlhttprequest", xhrTargets.get(target)));

    patchMethod(globalThis.Navigator && Navigator.prototype, "sendBeacon", (args) => {
      recordSink("beacon", args[0]);
    });
    patchConstructor(globalThis, "WebSocket", (args) => recordSink("websocket", args[0]));
  }

  function canvasResult() {
    const drawing = sum("canvas", ["canvas.fillText", "canvas.strokeText", "canvas.fillRect", "canvas.strokeRect", "canvas.arc", "canvas.bezierCurveTo", "canvas.drawImage", "canvas.putImageData"]);
    const textMeasurement = value("canvas", "canvas.measureText");
    const readback = sum("canvas", ["canvas.toDataURL", "canvas.toBlob", "canvas.convertToBlob", "canvas.getImageData"]);
    const score = readback && (drawing || textMeasurement) ? 9 : readback ? 4 : textMeasurement >= 10 ? 5 : 0;
    return { score, evidence: { drawing_calls: drawing, text_measurements: textMeasurement, readback_calls: readback, methods: keys("canvas", "canvas.") } };
  }

  function webglResult() {
    const metadata = value("webgl", "webgl.getExtension:WEBGL_debug_renderer_info") + value("webgl", "webgl.getSupportedExtensions") + value("webgl", "webgl.getShaderPrecisionFormat") + [7936, 7937, 3379, 3386, 35724, 37445, 37446].reduce((total, parameter) => total + value("webgl", `webgl.getParameter:${parameter}`), 0);
    const rendering = sum("webgl", ["webgl.createShader", "webgl.shaderSource", "webgl.compileShader", "webgl.createProgram", "webgl.linkProgram", "webgl.bufferData", "webgl.drawArrays", "webgl.drawElements"]);
    const readback = sum("webgl", ["webgl.readPixels", "webgl.toDataURL", "webgl.toBlob", "webgl.convertToBlob"]);
    const score = readback && (metadata || rendering) ? 10 : metadata >= 3 ? 6 : 0;
    return { score, evidence: { metadata_calls: metadata, render_calls: rendering, readback_calls: readback, methods: keys("webgl", "webgl.") } };
  }

  function domResult() {
    const geometry = sumPrefix("dom", "dom.geometry.");
    const font = sumPrefix("dom", "dom.font.");
    const suspiciousTargets = sumPrefix("dom", "dom.geometry.element_rect:detached") + sumPrefix("dom", "dom.geometry.element_rect:hidden") + sumPrefix("dom", "dom.geometry.offsetWidth:detached") + sumPrefix("dom", "dom.geometry.offsetHeight:detached");
    const score = font >= 5 && geometry >= 5 ? 9 : font >= 10 ? 8 : suspiciousTargets >= 5 && geometry >= 10 ? 8 : geometry >= 25 ? 6 : 0;
    return { score, evidence: { geometry_reads: geometry, font_probes: font, suspicious_target_reads: suspiciousTargets, methods: keys("dom", "dom.") } };
  }

  function audioResult() {
    const offline = value("audio", "audio.context.offline") + value("audio", "audio.render.offline");
    const graph = sumPrefix("audio", "audio.graph.");
    const readback = sumPrefix("audio", "audio.readback.");
    const hardware = sumPrefix("audio", "audio.hardware.");
    const score = offline && readback ? 10 : offline && graph ? 8 : graph && readback ? 7 : hardware >= 3 ? 5 : 0;
    return { score, evidence: { offline_calls: offline, graph_calls: graph, readback_calls: readback, hardware_reads: hardware, methods: keys("audio", "audio.") } };
  }

  function navigatorResult() {
    const identity = sumPrefix("navigator", "navigator.identity.");
    const locale = sumPrefix("navigator", "navigator.locale.");
    const hardware = sumPrefix("navigator", "navigator.hardware.");
    const network = sumPrefix("navigator", "navigator.network.");
    const location = sumPrefix("navigator", "navigator.location.");
    const permissions = sumPrefix("navigator", "navigator.permissions.");
    const distinct = keys("navigator", "navigator.").length;
    const highEntropy = sumPrefix("navigator", "navigator.identity.highEntropy");
    const score = location ? 7 : highEntropy ? 7 : distinct >= 6 ? 7 : distinct >= 4 && (hardware || locale) ? 5 : permissions >= 4 ? 5 : 0;
    return { score, evidence: { identity_reads: identity, locale_reads: locale, hardware_reads: hardware, network_reads: network, location_calls: location, permission_queries: permissions, distinct_attributes: distinct, methods: keys("navigator", "navigator.") } };
  }

  function screenResult() {
    const resolution = sum("screen", ["screen.width", "screen.height", "screen.availWidth", "screen.availHeight", "screen.window.innerWidth", "screen.window.innerHeight", "screen.window.outerWidth", "screen.window.outerHeight"]);
    const color = sum("screen", ["screen.colorDepth", "screen.pixelDepth"]);
    const pixelRatio = value("screen", "screen.window.devicePixelRatio") + value("screen", "screen.visualViewport.scale") + value("screen", "screen.matchMedia:resolution");
    const orientation = sumPrefix("screen", "screen.orientation.");
    const mediaQueries = sumPrefix("screen", "screen.matchMedia:");
    const preferenceQueries = value("screen", "screen.matchMedia:preference") + value("screen", "screen.matchMedia:input");
    const groups = [resolution, color, pixelRatio, orientation, preferenceQueries].filter(Boolean).length;
    const score = groups >= 4 ? 7 : groups >= 3 ? 5 : 0;
    return { score, evidence: { resolution_reads: resolution, color_reads: color, pixel_ratio_reads: pixelRatio, orientation_reads: orientation, media_queries: mediaQueries, methods: keys("screen", "screen.") } };
  }

  function storageResult() {
    const cookie = sumPrefix("storage", "storage.cookie.");
    const webStorage = sumPrefix("storage", "storage.web.") + value("storage", "storage.local.access") + value("storage", "storage.session.access");
    const indexedDB = sumPrefix("storage", "storage.indexedDB.");
    const groups = [cookie, webStorage, indexedDB].filter(Boolean).length;
    const score = groups >= 2 ? 5 : webStorage >= 5 || indexedDB >= 3 ? 5 : 0;
    return { score, evidence: { cookie_calls: cookie, web_storage_calls: webStorage, indexed_db_calls: indexedDB, methods: keys("storage", "storage.") } };
  }

  function networkResult() {
    const webrtc = sumPrefix("network", "network.webrtc.");
    const extraction = value("network", "network.webrtc.localDescription") + value("network", "network.webrtc.candidate");
    const score = extraction && webrtc >= 4 ? 7 : webrtc >= 4 ? 5 : 0;
    return { score, evidence: { webrtc_calls: webrtc, candidate_reads: extraction, methods: keys("network", "network.") } };
  }

  function consistencyResult() {
    const language = (value("navigator", "navigator.locale.language") + value("navigator", "navigator.locale.languages")) > 0
      && keys("navigator", "navigator.locale.").some((name) => name.includes("resolvedOptions") || name.includes("supportedLocalesOf"));
    const resolution = (value("screen", "screen.width") + value("screen", "screen.height")) > 0
      && (value("screen", "screen.window.devicePixelRatio") + value("screen", "screen.window.innerWidth") + value("screen", "screen.window.outerWidth") + value("screen", "screen.matchMedia:resolution")) > 0;
    const identity = value("navigator", "navigator.identity.userAgent") > 0
      && (value("navigator", "navigator.identity.platform") + value("navigator", "navigator.identity.userAgentData") + sumPrefix("navigator", "navigator.identity.uaData.") + sumPrefix("navigator", "navigator.identity.highEntropy")) > 0;
    const checks = [language, resolution, identity].filter(Boolean).length;
    const consistencyState = state("consistency");
    for (const origin of [...state("navigator").origins, ...state("screen").origins]) consistencyState.origins.add(origin);
    const score = checks >= 3 ? 8 : checks >= 2 ? 6 : 0;
    return { score, evidence: { language_check: language, resolution_check: resolution, identity_check: identity, correlated_checks: checks } };
  }

  function confidence(score) { return score >= 8 ? "alto" : score >= 5 ? "médio" : "baixo"; }

  function sinkSnapshot() {
    return {
      total_calls: sinkState.total_calls,
      cross_origin_calls: sinkState.cross_origin_calls,
      temporally_correlated_calls: sinkState.temporally_correlated_calls,
      temporally_correlated_cross_origin_calls: sinkState.temporally_correlated_cross_origin_calls,
      kinds: { ...sinkState.kinds },
      correlation_window_ms: 5000,
      proves_information_flow: false,
    };
  }

  function send(api, result) {
    if (result.score < 5 || !globalThis.location) return;
    const apiState = state(api);
    const sinkEvidence = sinkSnapshot();
    const signature = JSON.stringify({
      score: result.score,
      methods: result.evidence.methods || result.evidence,
      has_sink: sinkEvidence.total_calls > 0,
      has_temporal_sink: sinkEvidence.temporally_correlated_calls > 0,
      has_temporal_cross_origin_sink: sinkEvidence.temporally_correlated_cross_origin_calls > 0,
    });
    if (lastSignatures.get(api) === signature) return;
    lastSignatures.set(api, signature);
    eventSequence += 1;
    const payload = {
      event_schema_version: 2,
      visit_id: String(globalThis.__trackingVisitId || ""),
      document_id: DOCUMENT_ID,
      sequence: eventSequence,
      observed_at_ms: Math.round(monotonicNow()),
      observed_at_epoch_ms: Math.round(epochNow() * 1000) / 1000,
      api,
      page_url: location.href,
      frame_url: location.href,
      source_origins: Array.from(apiState.origins).slice(0, 10),
      evidence: result.evidence,
      sink_evidence: sinkEvidence,
      score: result.score,
      confidence: confidence(result.score),
    };
    try {
      fetch(`${location.origin}${ENDPOINT}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        keepalive: true,
        credentials: "omit",
      }).catch(() => {});
    } catch (_) {}
  }

  function report() {
    reportTimer = null;
    send("canvas", canvasResult());
    send("webgl", webglResult());
    send("dom", domResult());
    send("audio", audioResult());
    send("navigator", navigatorResult());
    send("screen", screenResult());
    send("storage", storageResult());
    send("network", networkResult());
    send("consistency", consistencyResult());
  }

  function scheduleReport() {
    if (reportTimer) clearTimeout(reportTimer);
    reportTimer = setTimeout(report, 750);
  }

  patchCanvasPrototype(globalThis.HTMLCanvasElement && HTMLCanvasElement.prototype);
  patchCanvasPrototype(globalThis.OffscreenCanvas && OffscreenCanvas.prototype);
  patchDOM();
  patchAudio();
  patchNavigator();
  patchScreen();
  patchStorage();
  patchNetwork();
  patchSinks();
  patchResponseBytes();
  patchWebAssembly();
  patchTimingAndConcurrency();
  if (typeof globalThis.addEventListener === "function") {
    globalThis.addEventListener("pagehide", () => {
      report();
      reportWasm();
    }, { capture: true });
  }
})();
