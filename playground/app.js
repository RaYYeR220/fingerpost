// Fingerpost playground: the visitor's own browser is the oracle.
//
// For whatever is typed, three parsers answer side by side:
//   1. new URL() in this browser: native and instant, available from the first frame;
//   2. Fingerpost, the Python package, running in Pyodide inside worker.js;
//   3. urllib.parse from Python's standard library, the usual baseline.
// Fingerpost is the reference column: every cell that differs from it is marked.

const REPO_URL = "https://github.com/RaYYeR220/fingerpost";
const WPT_EVIDENCE = "https://wpt.fyi/results/url/url-constructor.any.html";

const COMPONENTS = ["href", "origin", "protocol", "username", "password", "host",
  "hostname", "port", "pathname", "search", "hash"];
const COLUMNS = [
  { key: "browser", label: "Your browser" },
  { key: "fingerpost", label: "Fingerpost" },
  { key: "urllib", label: "urllib.parse" },
];
const DEFAULT_PORTS = { ftp: 21, http: 80, https: 443, ws: 80, wss: 443 };

const DEBOUNCE_MS = 150;
const CELL_LIMIT = 160;      // UTF-16 units shown per table cell; the parse always sees everything
// Characters that fit on a signpost arm; the arm text is set larger on narrow screens.
const NARROW = window.matchMedia("(max-width: 720px)");
const armLimit = () => (NARROW.matches ? 24 : 32);
const SHARE_LIMIT = 4000;    // longer inputs are not written into the page link
const ERROR_LIMIT = 100;     // validation errors listed before "and N more"
const EXPLAIN_LINE_LIMIT = 240;
const EXPLAIN_CACHE = 16;    // traces kept for cases the visitor may come back to
const SNIPPET_RADIUS = 30;   // characters shown either side of an error position

const LONG_PATH_LENGTH = 1 << 20;

const PRESETS = [
  {
    id: "backslash", label: "Backslashes",
    input: "http:\\\\evil.example\\", base: "https://example.org/",
    caption: "Browsers read \\ as / in http and https URLs, so this goes to evil.example. " +
      "urllib.parse sees a path with no host at all, so a check that only blocks foreign hosts lets it through.",
  },
  {
    id: "backslash-at", label: "Backslash before @",
    input: "http://good.example\\@evil.example/", base: "",
    caption: "Browsers end the host at the backslash and go to good.example. " +
      "urllib.parse reads everything before @ as a username and goes to evil.example.",
  },
  {
    id: "hex-ipv4", label: "Hex IPv4",
    input: "http://0x7f.1/", base: "",
    caption: "0x7f.1 is 127.0.0.1 to every browser. urllib.parse keeps the spelling, " +
      "so a blocklist that compares strings against 127.0.0.1 misses it.",
  },
  {
    id: "xn-a", label: "xn--a",
    input: "https://xn--a.example/", base: "",
    caption: "xn--a is not valid Punycode. Since the URL Standard's December 2026 change, an all-ASCII host " +
      "is only lowercased: the problem is a validation error, not a failure. Parsers that predate the change, " +
      "such as Node.js 24, reject it; your browser may too.",
  },
  {
    id: "homograph", label: "Cyrillic а",
    input: "https://\u0430pple.com/", base: "",
    caption: "The first letter is Cyrillic. Browsers encode the host as xn--pple-43d.com, " +
      "a different domain from apple.com; urllib.parse keeps the Unicode spelling.",
  },
  {
    id: "drive-letter", label: "Not a drive letter",
    input: "file:///a:b/../x", base: "",
    caption: "A Windows drive letter is exactly two characters, so a:b is an ordinary segment and .. removes it: " +
      "file:///x. Node.js 24 gets this wrong (file:///a:b/x). Your browser may be right or wrong here.",
  },
  {
    id: "opaque-base", label: "Opaque base",
    input: "a#", base: "about:blank",
    caption: "Against a base like about:blank only a #fragment resolves, so this must fail. " +
      "Node.js 24 returns about:blank/a#. Your browser may be right or wrong here.",
  },
  {
    id: "mapped-ipv6", label: "IPv4 in IPv6",
    input: "https://[::ffff:127.0.0.1]/", base: "",
    caption: "An IPv4-mapped IPv6 address. Browsers rewrite it as [::ffff:7f00:1]; urllib.parse keeps the dotted form.",
  },
  {
    id: "port-zeros", label: "Port with 20 zeros",
    input: "https://example.org:" + "0".repeat(20) + "80/", base: "",
    caption: "Twenty zeros in front of 80. The standard reads the number, not the digits: the port is 80.",
  },
  {
    id: "long-path", label: "1 MB path",
    input: () => "https://example.org/" + "a".repeat(LONG_PATH_LENGTH), base: "",
    caption: "A path of 1,048,576 characters, generated on this page. Every parser reads all of it; " +
      "the column headings show how long each took.",
  },
  {
    id: "space-host", label: "Space in host",
    input: "http://exa mple.org/", base: "",
    caption: "The standard forbids a space in a domain, so Fingerpost stops and names the error and its index. " +
      "urllib.parse returns a host with a space in it. Chrome accepts it as exa%20mple.org, one of its known deviations.",
  },
  {
    id: "lone-surrogate", label: "Lone surrogate",
    input: "https://example.org/\ud800", base: "",
    caption: "Half of a UTF-16 surrogate pair. new URL() replaces it with U+FFFD before parsing, so the path " +
      "becomes /%EF%BF%BD. Fingerpost does the same with a Python string.",
  },
  {
    id: "everything", label: "A bit of everything",
    input: "https://user:pa ss@EXAMPLE.com:080/a/./b/../c?q=ü#f", base: "",
    caption: "Credentials with a space, an upper-case host, a port with a leading zero, dot segments and a " +
      "non-ASCII query, all normalised in one pass.",
  },
];
const DEFAULT_PRESET = "backslash";

// ------------------------------------------------------------------ state

const $ = (selector) => document.querySelector(selector);

const view = {
  input: $("#url-input"),
  base: $("#base-input"),
  length: $("#input-length"),
  chips: $("#presets"),
  caption: $("#preset-caption"),
  verdict: $("#verdict"),
  agreement: $("#agreement"),
  body: $("#compare-body"),
  meta: { browser: $("#meta-browser"), fingerpost: $("#meta-fingerpost"), urllib: $("#meta-urllib") },
  errors: $("#errors"),
  explain: $("#explain"),
  explainBody: $("#explain-body"),
  copy: $("#copy-link"),
  copyStatus: $("#copy-status"),
  runtime: $("#runtime"),
  signpost: $(".signpost-svg"),
  signpostDesc: $("#signpost-desc"),
};

const state = {
  current: { input: "", base: "" },
  preset: null,            // id of the preset the fields currently hold, if any
  browser: null,           // { ok, components | error, ms }
  python: { phase: "loading", message: "Starting Python", versions: null },
  result: null,            // worker answer for state.current, or null while it is computing
  explain: new Map(),      // case key -> rendered explanation
  nextId: 0,
  inFlight: null,          // the one job the worker is running
  waiting: new Map(),      // kind -> newest job not yet sent (older ones are dropped)
  touched: false,          // the visitor has changed something, so the link may change
};

// -------------------------------------------------------------- utilities

/** Create an element; children may be strings or nodes. Text never goes through innerHTML. */
function h(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === undefined || value === null || value === false) continue;
    if (name === "class") node.className = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child);
  }
  return node;
}

const caseKey = (c) => JSON.stringify([c.input, c.base]);
const sameCase = (a, b) => a.input === b.input && a.base === b.base;
const numberFormat = new Intl.NumberFormat("en-US");

function formatMs(ms) {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return "";
  if (ms < 0.1) return "<0.1 ms";
  if (ms < 10) return `${ms.toFixed(2)} ms`;
  if (ms < 100) return `${ms.toFixed(1)} ms`;
  return `${numberFormat.format(Math.round(ms))} ms`;
}

/** Cut a string to at most `limit` UTF-16 units without splitting a surrogate pair. */
function clip(text, limit) {
  if (text.length <= limit) return { shown: text, rest: 0 };
  let cut = limit;
  const last = text.charCodeAt(cut - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut -= 1;
  return { shown: text.slice(0, cut), rest: text.length - cut };
}

// Code points that would be invisible or misleading if printed as they are:
// controls, format characters, lone surrogates and every space except U+0020.
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Zs}]/u;
const NAMED_ESCAPES = { "\t": "\\t", "\n": "\\n", "\r": "\\r" };

function escapeFor(ch) {
  if (NAMED_ESCAPES[ch]) return NAMED_ESCAPES[ch];
  const cp = ch.codePointAt(0);
  return cp > 0xffff ? `\\U${cp.toString(16).padStart(8, "0")}` : `\\u${cp.toString(16).padStart(4, "0")}`;
}

/** Text as nodes, with invisible code points shown as dimmed escapes. */
function visible(text) {
  if (!INVISIBLE.test(text)) return [text];
  const nodes = [];
  let run = "";
  for (const ch of text) {
    if (ch !== " " && INVISIBLE.test(ch)) {
      if (run) nodes.push(run);
      run = "";
      nodes.push(h("span", { class: "esc" }, escapeFor(ch)));
    } else {
      run += ch;
    }
  }
  if (run) nodes.push(run);
  return nodes;
}

function plainVisible(text) {
  let out = "";
  for (const ch of text) out += ch !== " " && INVISIBLE.test(ch) ? escapeFor(ch) : ch;
  return out;
}

// ---------------------------------------------------- shareable link (#hash)

// encodeURIComponent throws on a lone surrogate, and the lone-surrogate preset
// is exactly the kind of case worth sharing. Such code points are written as
// their WTF-8 bytes (%ED%A0%80) and decoded by hand.
function encodeComponent(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) {
      out += [0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)]
        .map((byte) => "%" + byte.toString(16).toUpperCase()).join("");
    } else {
      out += encodeURIComponent(ch);
    }
  }
  return out;
}

function decodeComponent(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return decodeWtf8(text);
  }
}

function decodeWtf8(text) {
  const bytes = [];
  for (let i = 0; i < text.length;) {
    if (text[i] === "%" && /^[0-9a-fA-F]{2}$/.test(text.slice(i + 1, i + 3))) {
      bytes.push(parseInt(text.slice(i + 1, i + 3), 16));
      i += 3;
    } else {
      const cp = text.codePointAt(i);
      bytes.push(...new TextEncoder().encode(String.fromCodePoint(cp)));
      i += cp > 0xffff ? 2 : 1;
    }
  }
  let out = "";
  for (let i = 0; i < bytes.length;) {
    const lead = bytes[i];
    const length = lead < 0x80 ? 1 : lead >> 5 === 6 ? 2 : lead >> 4 === 14 ? 3 : lead >> 3 === 30 ? 4 : 0;
    let cp = length === 1 ? lead : lead & (0xff >> (length + 1));
    let valid = length > 0 && i + length <= bytes.length;
    for (let k = 1; valid && k < length; k += 1) {
      if (bytes[i + k] >> 6 !== 2) valid = false;
      else cp = (cp << 6) | (bytes[i + k] & 0x3f);
    }
    if (!valid || cp > 0x10ffff) {
      out += "\ufffd";
      i += 1;
    } else {
      out += String.fromCodePoint(cp);
      i += length;
    }
  }
  return out;
}

function readHash() {
  const fields = {};
  for (const part of location.hash.replace(/^#/, "").split("&")) {
    const at = part.indexOf("=");
    if (at > 0) fields[part.slice(0, at)] = decodeComponent(part.slice(at + 1));
  }
  return fields;
}

function shareHash() {
  const { input, base } = state.current;
  if (input.length > SHARE_LIMIT) {
    return state.preset === "long-path" ? "#preset=long-path" : null;
  }
  let hash = "#input=" + encodeComponent(input);
  if (base) hash += "&base=" + encodeComponent(base);
  return hash;
}

function writeHash() {
  if (!state.touched) return;
  const hash = shareHash();
  const url = location.pathname + location.search + (hash ?? "");
  // replaceState: typing must not fill the back button with one entry per keystroke.
  if (url !== location.pathname + location.search + location.hash) history.replaceState(null, "", url);
}

// ------------------------------------------------------------- the parsers

function parseInBrowser(input, base) {
  const start = performance.now();
  try {
    const url = base === "" ? new URL(input) : new URL(input, base);
    const ms = performance.now() - start;
    const components = {};
    for (const name of COMPONENTS) components[name] = url[name];
    return { ok: true, components, ms };
  } catch (error) {
    return { ok: false, error: `${error.name}: ${error.message}`, ms: performance.now() - start };
  }
}

function browserName() {
  const ua = navigator.userAgent;
  const rules = [[/Firefox\/(\d+)/, "Firefox"], [/Edg\/(\d+)/, "Edge"], [/OPR\/(\d+)/, "Opera"],
    [/Chrom(?:e|ium)\/(\d+)/, "Chrome"], [/Version\/(\d+)[.\d]* .*Safari\//, "Safari"]];
  for (const [pattern, name] of rules) {
    const match = ua.match(pattern);
    if (match) return `${name} ${match[1]}`;
  }
  return "";
}

const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });

worker.addEventListener("message", ({ data }) => {
  if (data.type === "status") {
    state.python.message = data.text;
    renderAll();
  } else if (data.type === "ready") {
    state.python = { phase: "ready", message: "", versions: data.versions };
    renderRuntime();
  } else if (data.type === "failed") {
    pythonFailed(data.message);
  } else if (data.type === "result") {
    onWorkerResult(data);
  }
});

worker.addEventListener("error", (event) => {
  // A worker that cannot even load (network, blocked CDN) reports here.
  event.preventDefault();
  pythonFailed(event.message || "Pyodide could not be downloaded from cdn.jsdelivr.net");
});

function pythonFailed(message) {
  state.python = { phase: "failed", message, versions: null };
  state.inFlight = null;
  state.waiting.clear();
  renderAll();
}

function ask(kind) {
  if (state.python.phase === "failed") return;
  const job = { type: kind, id: ++state.nextId, input: state.current.input, base: state.current.base };
  state.waiting.set(kind, job);
  pump();
}

/** Send the next job if the worker is idle. Analysis goes before explanation. */
function pump() {
  if (state.inFlight) return;
  for (const kind of ["analyse", "explain"]) {
    const job = state.waiting.get(kind);
    if (!job) continue;
    state.waiting.delete(kind);
    state.inFlight = job;
    worker.postMessage({ ...job, base: job.base === "" ? null : job.base });
    return;
  }
}

function onWorkerResult(message) {
  const job = state.inFlight;
  state.inFlight = null;
  if (job && job.id === message.id) {
    if (message.kind === "explain") {
      state.explain.set(caseKey(job), message.data);
      // A trace can be long; keep only the most recent few.
      if (state.explain.size > EXPLAIN_CACHE) state.explain.delete(state.explain.keys().next().value);
      if (sameCase(job, state.current)) renderExplain();
    } else if (sameCase(job, state.current)) {
      // Results for an input the visitor has already replaced are dropped:
      // they would be compared against the wrong browser column.
      state.result = message.data;
      renderAll();
    }
  }
  pump();
}

// ---------------------------------------------------------------- the case

function setCase(input, base, { preset = null, fromUser = true } = {}) {
  state.current = { input, base };
  state.preset = preset;
  if (fromUser) state.touched = true;
  state.browser = parseInBrowser(input, base);
  state.result = null;
  ask("analyse");
  if (view.explain.open && !state.explain.has(caseKey(state.current))) ask("explain");
  renderAll();
  writeHash();
}

function loadPreset(id, { fromUser = true } = {}) {
  const preset = PRESETS.find((p) => p.id === id);
  if (!preset) return;
  const input = typeof preset.input === "function" ? preset.input() : preset.input;
  view.input.value = input;
  view.base.value = preset.base;
  sizeInput();
  setCase(input, preset.base, { preset: id, fromUser });
}

/** The preset whose fields the visitor has typed back exactly, if any (generated inputs never match). */
function presetFor(input, base) {
  const match = PRESETS.find((p) => typeof p.input === "string" && p.input === input && p.base === base);
  return match ? match.id : null;
}

let debounceTimer = 0;
function onFieldInput() {
  sizeInput();
  renderLength();
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    const input = view.input.value;
    const base = view.base.value;
    if (sameCase({ input, base }, state.current)) return;
    setCase(input, base, { preset: presetFor(input, base) });
  }, DEBOUNCE_MS);
}

function sizeInput() {
  const field = view.input;
  if (field.value.length > 20000) {
    field.style.height = "";  // a fixed, scrolling box; measuring 1 MB of wrapped text is not worth it
    field.rows = 4;
    return;
  }
  field.rows = 1;
  field.style.height = "auto";
  field.style.height = `${field.scrollHeight + 2}px`;
}

// ------------------------------------------------------------- rendering

function renderAll() {
  renderLength();
  renderChips();
  // While Python works on a new input, keep showing the last complete answer
  // (dimmed if it takes a while) rather than mixing a fresh browser column with
  // a stale Python one, which would mark differences that do not exist.
  const computing = state.python.phase === "ready" && !state.result;
  document.body.classList.toggle("is-computing", computing);
  if (computing) return;
  renderSummary();
  renderTable();
  renderErrors();
  renderSignpost();
  renderExplain();
}

/** Code points, as Python counts them; a loop, because spreading 1 MB into an array is slow. */
function codePointCount(text) {
  let count = 0;
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    const next = text.charCodeAt(i + 1);
    if (unit >= 0xd800 && unit <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) i += 1;
    count += 1;
  }
  return count;
}

function renderLength() {
  const length = codePointCount(view.input.value);
  view.length.textContent = length === 1 ? "1 character" : `${numberFormat.format(length)} characters`;
  view.copy.disabled = shareHash() === null;
  view.copy.title = view.copy.disabled ? "This input is too long to fit in a link" : "";
}

function renderChips() {
  if (!view.chips.childElementCount) {
    for (const preset of PRESETS) {
      const chip = h("button", { type: "button", class: "chip", "data-preset": preset.id, "aria-pressed": "false" },
        preset.label);
      chip.addEventListener("click", () => loadPreset(preset.id));
      view.chips.append(chip);
    }
  }
  for (const chip of view.chips.children) {
    chip.setAttribute("aria-pressed", String(chip.dataset.preset === state.preset));
  }
  const preset = PRESETS.find((p) => p.id === state.preset);
  view.caption.textContent = preset ? preset.caption : "";
}

/** The Python half of the current case, or a reason it is not available yet. */
function pythonColumns() {
  if (state.python.phase === "failed") return { status: "failed" };
  if (!state.result) return { status: "pending" };
  if (state.result.internal_error) return { status: "error", message: state.result.internal_error };
  return { status: "ready", ...state.result };
}

function columnValue(column, py, name) {
  if (column === "browser") return state.browser.ok ? state.browser.components[name] : undefined;
  const data = py[column];
  return data && data.ok ? data.components[name] : undefined;
}

function columnOk(column, py) {
  if (column === "browser") return state.browser.ok;
  return Boolean(py[column] && py[column].ok);
}

function failureText(column, py) {
  if (column === "browser") return [state.browser.error, null];
  const data = py[column];
  if (column === "urllib") return [data.error, null];
  const where = data.position === null ? "in the base URL" : `at index ${numberFormat.format(data.position)}`;
  return [`${data.code} ${where}`, data.detail || null];
}

function valueNode(value) {
  if (value === null) return h("span", { class: "value-none", title: "urllib.parse has no equivalent" }, "—");
  if (value === "") return h("span", { class: "value-empty" }, "empty");
  const { shown, rest } = clip(value, CELL_LIMIT);
  return h("span", {}, visible(shown),
    rest ? h("span", { class: "value-more" }, ` … +${numberFormat.format(rest)} more`) : null);
}

function renderTable() {
  const py = pythonColumns();
  const reference = py.status === "ready" ? py.fingerpost : null;
  const rows = COMPONENTS.map((name, rowIndex) => {
    const cells = COLUMNS.map(({ key, label }) => {
      const cell = h("td", { "data-label": label });
      if (key !== "browser" && py.status !== "ready") {
        cell.append(pendingNode(py, rowIndex));
        if (py.status === "pending") cell.classList.add("is-pending");
        return cell;
      }
      if (!columnOk(key, py)) {
        cell.classList.add("is-fail");
        if (rowIndex === 0) {
          const [text, detail] = failureText(key, py);
          cell.append(h("span", {}, text, detail ? h("span", { class: "fail-detail" }, detail) : null));
        } else {
          cell.append(h("span", {}, ""));
        }
        return cell;
      }
      const value = columnValue(key, py, name);
      cell.append(valueNode(value));
      if (key !== "fingerpost" && reference && value !== null) {
        const differs = !reference.ok || value !== reference.components[name];
        if (differs) {
          cell.classList.add("is-differs");
          cell.title = "Differs from Fingerpost";
        }
      }
      return cell;
    });
    return h("tr", {}, h("th", { scope: "row" }, name), cells);
  });
  view.body.replaceChildren(...rows);

  view.meta.browser.textContent = [browserName(), formatMs(state.browser.ms)].filter(Boolean).join(" · ");
  if (py.status === "ready") {
    view.meta.fingerpost.textContent = `Python ${state.python.versions?.python ?? ""} · ${formatMs(py.fingerpost.ms)}`;
    view.meta.urllib.textContent = `Python ${state.python.versions?.python ?? ""} · ${formatMs(py.urllib.ms)}`;
  } else {
    const text = py.status === "failed" ? "not available" : state.python.phase === "loading" ? `${state.python.message}…` : "parsing…";
    view.meta.fingerpost.textContent = text;
    view.meta.urllib.textContent = text;
  }
}

function pendingNode(py, rowIndex) {
  if (py.status === "failed") {
    return h("span", { class: "value-loading" }, rowIndex === 0 ? "Python could not start" : "");
  }
  if (py.status === "error") {
    return h("span", { class: "value-loading" }, rowIndex === 0 ? `Internal error: ${py.message}` : "");
  }
  return h("span", { class: "value-loading" }, rowIndex === 0 ? `${state.python.message}…` : "");
}

function dest(viewOf) {
  if (!viewOf.host) return null;
  const port = viewOf.port !== null && viewOf.port !== DEFAULT_PORTS[viewOf.scheme] ? `:${viewOf.port}` : "";
  return `${viewOf.scheme}://${viewOf.host}${port}`;
}

const show = (text) => plainVisible(clip(text, 80).shown + (text.length > 80 ? "…" : ""));

function verdictContent(comparison) {
  if (!comparison.standard) return [false, "No verdict.", ` ${comparison.error ?? ""}`];
  const s = comparison.standard;
  const u = comparison.urllib;
  const urllibSees = u.ok ? (u.host ? `sees ${show(dest(u))}` : "finds no host") : `raises ${u.error}`;
  switch (comparison.verdict) {
    case "agree":
      return s.host
        ? [false, "Same destination.", ` urllib.parse and the URL Standard both go to ${show(dest(s))}.`]
        : [false, "No host on either side.", ` Both parsers read a ${s.scheme}: URL without a host.`];
    case "same-destination":
      return [false, "Same destination, different spelling.",
        ` urllib.parse reports ${show(u.host)}, the standard ${show(s.host)}. ` +
        "An allowlist that compares strings sees two different hosts."];
    case "different-destination":
      return [true, "Different destination.",
        ` A check written with urllib.parse ${urllibSees}; browsers go to ${s.host ? show(dest(s)) : "a URL with no host"}.`];
    case "urllib-only":
      return [true, "urllib.parse accepts what browsers reject.",
        ` urllib.parse finds the host ${show(u.host)}; the URL Standard stops with ${s.error}.`];
    case "standard-only":
      return u.ok
        ? [true, "urllib.parse finds no host.", ` Browsers go to ${show(dest(s))}. ` +
          "A check like “no netloc means same site” lets it through."]
        : [true, "urllib.parse raises; browsers do not.", ` Browsers go to ${show(dest(s))}, ` +
          `while urllib.parse raises ${u.error}.`];
    case "both-reject":
      return [false, "Neither parser finds a host.",
        ` The URL Standard ${s.ok ? "reads a URL without a host" : `stops with ${s.error}`}; urllib.parse ${urllibSees}.`];
    default:
      return [false, "No verdict.", ` ${comparison.error ?? ""}`];
  }
}

function renderSummary() {
  const py = pythonColumns();
  view.verdict.classList.remove("is-alarm");
  view.agreement.className = "agreement";
  if (py.status === "failed") {
    const reason = state.python.message.replace(/\.$/, "");
    view.verdict.replaceChildren(h("strong", {}, "Python could not start."),
      ` Reason: ${reason}. The “Your browser” column still works.`);
    view.agreement.replaceChildren();
    return;
  }
  if (py.status === "error") {
    view.verdict.replaceChildren(h("strong", {}, "Internal error."), ` ${py.message}`);
    view.agreement.replaceChildren();
    return;
  }
  if (py.status === "pending") {
    // Keep the previous sentence while a quick parse runs; only the first load says so.
    if (state.python.phase === "loading") {
      view.verdict.replaceChildren(h("strong", {}, "Starting Python in this tab."),
        " Your browser has answered already; Fingerpost and urllib.parse fill in once Python is ready.");
      view.agreement.replaceChildren();
    }
    return;
  }
  const [alarm, title, body] = verdictContent(py.comparison);
  view.verdict.classList.toggle("is-alarm", alarm);
  view.verdict.replaceChildren(h("strong", {}, title), body);
  renderAgreement(py);
}

function renderAgreement(py) {
  const browser = state.browser;
  const fp = py.fingerpost;
  const evidence = () => [" Browsers, Chrome included, deviate from the standard in a few known places; ",
    h("a", { href: WPT_EVIDENCE, target: "_blank", rel: "noopener" }, "see the evidence on wpt.fyi"), "."];
  let tone;
  let content;
  if (browser.ok && fp.ok) {
    const differing = COMPONENTS.filter((name) => browser.components[name] !== fp.components[name]);
    if (differing.length === 0) {
      tone = "is-agree";
      content = ["Your browser agrees with Fingerpost on every component."];
    } else {
      tone = "is-differs";
      content = [`Your browser differs on: ${differing.join(", ")}.`, ...evidence()];
    }
  } else if (!browser.ok && !fp.ok) {
    tone = "is-agree";
    content = ["Your browser and Fingerpost both reject this input."];
  } else if (!browser.ok) {
    tone = "is-differs";
    content = ["Your browser rejects this input; Fingerpost accepts it.", ...evidence()];
  } else {
    tone = "is-differs";
    content = [`Your browser accepts this input; Fingerpost rejects it (${fp.code}).`, ...evidence()];
  }
  view.agreement.className = `agreement ${tone}`;
  view.agreement.replaceChildren(...content);
}

// Validation errors

function codePointWindow(text, position) {
  // Positions count code points (Python indexes strings that way); walk the
  // string instead of spreading it, so a 1 MB input costs only what is shown.
  const start = Math.max(0, position - SNIPPET_RADIUS);
  const end = position + SNIPPET_RADIUS;
  let index = 0;
  let before = "";
  let at = "";
  let after = "";
  let truncatedEnd = false;
  for (const ch of text) {
    if (index >= end) { truncatedEnd = true; break; }
    if (index >= start) {
      if (index < position) before += ch;
      else if (index === position) at = ch;
      else after += ch;
    }
    index += 1;
  }
  return { before, at, after, truncatedStart: start > 0, truncatedEnd };
}

function snippetNode(text, position) {
  const w = codePointWindow(text, position);
  const prefix = w.truncatedStart ? "…" : "";
  const shownBefore = prefix + plainVisible(w.before);
  const shownAt = w.at ? plainVisible(w.at) : " ";
  const caretWidth = w.at ? [...shownAt].length : 1;
  // The caret line repeats the text before the error, invisibly, so the caret
  // lands under the right glyph whatever the font does with wide characters.
  return h("pre", { class: "snippet", "aria-hidden": "true" },
    shownBefore, h("mark", {}, shownAt), plainVisible(w.after) + (w.truncatedEnd ? "…" : ""), "\n",
    h("span", { class: "ghost" }, shownBefore), h("span", { class: "caret" }, "^".repeat(caretWidth)));
}

function groupErrors(errors) {
  // The standard reports some errors once per state it passes through, so the
  // same name at the same index can repeat; show it once with a count.
  const groups = [];
  for (const error of errors) {
    const last = groups[groups.length - 1];
    if (last && last.code === error.code && last.position === error.position && last.fatal === error.fatal) {
      last.count += 1;
    } else {
      groups.push({ ...error, count: 1 });
    }
  }
  return groups;
}

function renderErrors() {
  const py = pythonColumns();
  if (py.status !== "ready") {
    const text = py.status === "pending" ? "Listed once Python is ready." : "Not available without Python.";
    view.errors.replaceChildren(h("p", { class: "explain-note" }, text));
    return;
  }
  const fp = py.fingerpost;
  if (fp.ok && fp.errors.length === 0) {
    view.errors.replaceChildren(h("p", { class: "errors-none" },
      "None. This is a valid URL string: nothing had to be repaired."));
    return;
  }
  const groups = groupErrors(fp.errors);
  const items = groups.slice(0, ERROR_LIMIT).map((error) => {
    const where = error.position === null ? "in the base URL" : `at index ${numberFormat.format(error.position)}`;
    return h("li", { class: "error-item" },
      h("div", { class: "error-head" },
        h("a", { class: "error-code", href: error.link, target: "_blank", rel: "noopener" }, error.code),
        h("span", { class: "error-pos" }, where),
        error.count > 1 ? h("span", { class: "error-repeat" }, `reported ${error.count} times`) : null,
        error.fatal ? h("span", { class: "error-fatal" }, "stops the parser") : null),
      h("p", { class: "error-summary" }, error.summary,
        error.detail ? [" ", h("code", {}, error.detail)] : null),
      error.position === null ? null : snippetNode(state.current.input, error.position));
  });
  const hidden = groups.length - items.length;
  const extra = hidden + (fp.dropped || 0);
  const list = h("ol", { class: "error-list" }, items);
  if (extra === 0) {
    view.errors.replaceChildren(list);
    return;
  }
  view.errors.replaceChildren(list, h("p", { class: "errors-more" }, `And ${numberFormat.format(extra)} more` +
    (fp.dropped ? " (Fingerpost records the first 1,000 errors and counts the rest)." : ".")));
}

// Explain

function renderExplain() {
  if (!view.explain.open) return;
  const data = state.explain.get(caseKey(state.current));
  if (state.python.phase === "failed") {
    view.explainBody.replaceChildren(h("p", { class: "explain-note" }, "Not available without Python."));
    return;
  }
  if (!data) {
    view.explainBody.replaceChildren(h("p", { class: "explain-note" },
      state.python.phase === "loading" ? `${state.python.message}…` : "Tracing…"));
    return;
  }
  if (!data.ok) {
    view.explainBody.replaceChildren(h("p", { class: "explain-note" }, data.message ?? data.internal_error ?? ""));
    return;
  }
  const lines = data.text.split("\n").map((line) => {
    const { shown, rest } = clip(line, EXPLAIN_LINE_LIMIT);
    return rest ? `${shown} … +${numberFormat.format(rest)} more` : shown;
  });
  view.explainBody.replaceChildren(h("pre", { tabindex: "0", "aria-label": "Parser trace" }, lines.join("\n")));
}

view.explain.addEventListener("toggle", () => {
  if (view.explain.open && !state.explain.has(caseKey(state.current))) ask("explain");
  renderExplain();
});

// Signpost

// Top arm swings up, bottom arm swings down, so a swung arm never crosses another.
const ARM_SWING = { browser: -12, fingerpost: 0, urllib: 12 };

function armText(text) {
  const shown = plainVisible(text);
  const chars = [...shown];
  const limit = armLimit();
  return chars.length > limit ? chars.slice(0, limit - 1).join("") + "…" : shown;
}

/** What each arm of the signpost shows: a state class and a label. */
function armModels() {
  const py = pythonColumns();
  const browser = state.browser;
  const hostOf = (components) => (components.host ? armText(components.host) : "no host");
  const arms = {
    browser: browser.ok
      ? { tone: "neutral", text: hostOf(browser.components) }
      : { tone: "fail", text: "rejects it" },
  };
  if (py.status !== "ready") {
    const text = py.status === "pending" ? "starting Python…" : "not available";
    arms.fingerpost = { tone: "loading", text };
    arms.urllib = { tone: "loading", text };
    return arms;
  }
  const fp = py.fingerpost;
  const lib = py.urllib;
  arms.fingerpost = fp.ok ? { tone: "reference", text: hostOf(fp.components) } : { tone: "fail", text: `rejects: ${fp.code}` };

  // The browser arm compares the whole URL: both follow the same standard, so
  // any difference at all is a disagreement worth pointing at.
  if (browser.ok) {
    const same = fp.ok && COMPONENTS.every((name) => browser.components[name] === fp.components[name]);
    arms.browser.tone = same ? "agree" : "differs";
    if (!same && fp.ok) {
      const differing = COMPONENTS.filter((name) => name !== "href" && browser.components[name] !== fp.components[name]);
      arms.browser.note = `${differing.join(", ")} differs`;
    }
  }

  // urllib's spelling never matches the standard's character for character, so
  // its arm follows the destination: scheme, host and port, as compare() judges it.
  if (!lib.ok) {
    arms.urllib = { tone: "fail", text: "raises ValueError" };
  } else {
    const verdict = py.comparison.verdict;
    const parallel = fp.ok && (verdict === "agree" || verdict === "same-destination");
    arms.urllib = { tone: parallel ? "agree" : "differs", text: hostOf(lib.components) };
    if (verdict === "same-destination") arms.urllib.note = "same host, other spelling";
  }
  return arms;
}

const ARM_NAMES = { browser: "browser", fingerpost: "fingerpost", urllib: "urllib.parse" };

function renderSignpost() {
  const arms = armModels();
  const description = [];
  for (const [key, model] of Object.entries(arms)) {
    const group = view.signpost.querySelector(`[data-arm="${key}"]`);
    group.classList.remove("is-agree", "is-differs", "is-fail", "is-loading", "is-reference", "is-neutral");
    group.classList.add(`is-${model.tone}`);
    const angle = model.tone === "differs" ? ARM_SWING[key] : 0;
    group.querySelector(".arm-swing").style.setProperty("--angle", `${angle}deg`);
    group.querySelector(".arm-host").textContent = model.text;
    group.querySelector(".arm-name").textContent = ARM_NAMES[key] + (model.note ? ` · ${model.note}` : "");
    description.push(`${ARM_NAMES[key]}: ${model.text}${model.tone === "differs" ? " (points elsewhere)" : ""}.`);
  }
  if (description.length) view.signpostDesc.textContent = description.join(" ");
}

function renderRuntime() {
  const v = state.python.versions;
  if (!v) return;
  view.runtime.textContent = `Fingerpost ${v.fingerpost} on Python ${v.python} (Pyodide ${v.pyodide}), ` +
    "running in this tab. Nothing you type leaves your browser.";
}

// ------------------------------------------------------------------ wiring

function wireRepoLinks() {
  for (const link of document.querySelectorAll("[data-repo-link]")) {
    link.href = link.dataset.repoLink === "readme" ? `${REPO_URL}#readme` : REPO_URL;
  }
}

function loadFromHash({ fromUser }) {
  const fields = readHash();
  if (fields.preset && PRESETS.some((p) => p.id === fields.preset)) {
    loadPreset(fields.preset, { fromUser });
    return true;
  }
  if ("input" in fields) {
    const input = fields.input;
    const base = fields.base ?? "";
    view.input.value = input;
    view.base.value = base;
    sizeInput();
    setCase(input, base, { preset: presetFor(input, base), fromUser });
    return true;
  }
  return false;
}

view.input.addEventListener("input", onFieldInput);
view.base.addEventListener("input", onFieldInput);
view.input.addEventListener("keydown", (event) => {
  // Results are live; Enter alone would only insert a newline the parser strips.
  if (event.key === "Enter" && !event.shiftKey) event.preventDefault();
});
document.getElementById("probe").addEventListener("submit", (event) => event.preventDefault());
window.addEventListener("hashchange", () => loadFromHash({ fromUser: false }));
window.addEventListener("resize", sizeInput);
NARROW.addEventListener("change", () => { if (state.result || state.python.phase !== "ready") renderSignpost(); });

view.copy.addEventListener("click", async () => {
  const hash = shareHash();
  if (hash === null) return;
  const link = location.origin + location.pathname + location.search + hash;
  try {
    await navigator.clipboard.writeText(link);
    view.copyStatus.textContent = "Link copied.";
  } catch {
    view.copyStatus.textContent = "Copy failed; the link is in the address bar.";
    history.replaceState(null, "", link);
  }
  setTimeout(() => { view.copyStatus.textContent = ""; }, 2400);
});

wireRepoLinks();
if (!loadFromHash({ fromUser: false })) loadPreset(DEFAULT_PRESET, { fromUser: false });
