// Python side of the playground, run in a module Web Worker.
//
// Why a worker: Pyodide needs a few seconds to start, and a 1 MB input takes a
// noticeable moment to parse in WebAssembly. Neither may freeze typing or the
// "Your browser" column, which must work from the first frame.
//
// Protocol (all messages are plain objects):
//   main -> worker  { type: "analyse" | "explain", id, input, base }
//   worker -> main  { type: "status", text }            while booting
//                   { type: "ready", versions }         once Python can parse
//                   { type: "failed", message }         if booting failed
//                   { type: "result", id, kind, data }  one per request

import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const PYODIDE_INDEX = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";

// The package lives in the repository next to this page; GitHub Pages serves
// the repository root, so the sources are one directory up.
const SOURCE_DIR = new URL("../src/fingerpost/", import.meta.url);
const MODULE_LIST = new URL("./modules.json", import.meta.url);
const SITE_DIR = "/home/pyodide/site";

// Strings cross the JS/Python boundary as JSON. JSON.stringify escapes a lone
// surrogate as "\ud800" and json.loads turns it back into that exact code
// point, so hostile inputs reach the parser unchanged. In the other direction
// ensure_ascii keeps lone surrogates in results (urllib passes them through)
// from breaking the conversion.
const GLUE = String.raw`
import json
import platform
import sys
import time
import urllib.parse

sys.path.insert(0, "${SITE_DIR}")

import fingerpost
from fingerpost import URL, URLParseError
from fingerpost._diff import compare
from fingerpost._explain import explain

# explain() records one trace step per input character; past this size the
# trace costs more than it teaches.
EXPLAIN_LIMIT = 100_000


def _error(error, fatal=False):
    return {
        "code": error.code,
        "position": error.position,
        "detail": error.detail,
        "summary": error.info.summary,
        "link": error.info.spec_link,
        "fatal": fatal,
    }


def _fingerpost(text, base):
    start = time.perf_counter()
    try:
        url = URL(text, base)
    except URLParseError as exc:
        ms = (time.perf_counter() - start) * 1000
        # exc.errors ends with the error that stopped the parser.
        errors = [_error(e, fatal=i == len(exc.errors) - 1) for i, e in enumerate(exc.errors)]
        return {"ok": False, "ms": ms, "code": exc.code, "position": exc.position,
                "detail": exc.detail, "errors": errors, "dropped": 0}
    ms = (time.perf_counter() - start) * 1000
    components = url.components()
    components.pop("host_kind", None)
    return {"ok": True, "ms": ms, "components": components,
            "errors": [_error(e) for e in url.validation_errors],
            "dropped": getattr(url, "_dropped", 0)}


def _urllib(text, base):
    # Mirrors fingerpost._diff.urllib_view, but keeps urllib's own spelling of
    # every component (no default ports filled in) so the table shows exactly
    # what a program calling urlsplit() would read.
    start = time.perf_counter()
    try:
        joined = urllib.parse.urljoin(base, text) if base is not None else text
        parts = urllib.parse.urlsplit(joined)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        return {"ok": False, "ms": (time.perf_counter() - start) * 1000,
                "error": f"ValueError: {exc}"}
    ms = (time.perf_counter() - start) * 1000
    if hostname is not None and ":" in hostname:
        hostname = f"[{hostname}]"  # urllib drops IPv6 brackets; browsers keep them
    host = "" if hostname is None else hostname + ("" if port is None else f":{port}")
    return {"ok": True, "ms": ms, "components": {
        "href": parts.geturl(),
        "origin": None,  # urllib.parse has no notion of an origin
        "protocol": parts.scheme + ":" if parts.scheme else "",
        "username": parts.username or "",
        "password": parts.password or "",
        "host": host,
        "hostname": hostname or "",
        "port": "" if port is None else str(port),
        "pathname": parts.path,
        "search": "?" + parts.query if parts.query else "",
        "hash": "#" + parts.fragment if parts.fragment else "",
    }}


def _analyse(text, base):
    try:
        comparison = compare(text, base).as_dict()
    except Exception as exc:  # never expected; shown rather than thrown
        comparison = {"verdict": "internal-error", "error": f"{type(exc).__name__}: {exc}"}
    return {"fingerpost": _fingerpost(text, base), "urllib": _urllib(text, base),
            "comparison": comparison}


def _explain(text, base):
    if len(text) > EXPLAIN_LIMIT:
        return {"ok": False, "message": f"The step-by-step trace is limited to inputs of "
                f"{EXPLAIN_LIMIT:,} characters; this one has {len(text):,}."}
    try:
        return {"ok": True, "text": explain(text, base).render()}
    except URLParseError as exc:  # raised only when the base URL itself is invalid
        return {"ok": False, "message": f"The base URL is invalid: {exc.code}."}


def handle(request_json):
    request = json.loads(request_json)
    text, base = request["input"], request["base"]
    try:
        data = _explain(text, base) if request["kind"] == "explain" else _analyse(text, base)
    except Exception as exc:
        # A bug in the parser must surface on the page, not as an uncaught
        # error in the console.
        data = {"internal_error": f"{type(exc).__name__}: {exc}"}
    return json.dumps(data, ensure_ascii=True)


VERSIONS = json.dumps({"python": platform.python_version(),
                       "fingerpost": fingerpost.__version__})
`;

function status(text) {
  self.postMessage({ type: "status", text });
}

async function fetchSources() {
  const listResponse = await fetch(MODULE_LIST);
  if (!listResponse.ok) throw new Error(`modules.json: HTTP ${listResponse.status}`);
  const names = await listResponse.json();
  return Promise.all(names.map(async (name) => {
    const response = await fetch(new URL(name, SOURCE_DIR));
    if (!response.ok) throw new Error(`src/fingerpost/${name}: HTTP ${response.status}`);
    return [name, await response.text()];
  }));
}

async function boot() {
  status("Downloading Python");
  // Fetch the package while the interpreter downloads; both take a moment.
  const [pyodide, sources] = await Promise.all([
    loadPyodide({ indexURL: PYODIDE_INDEX }),
    fetchSources(),
  ]);
  status("Loading Fingerpost");
  const packageDir = `${SITE_DIR}/fingerpost`;
  pyodide.FS.mkdirTree(packageDir);
  for (const [name, text] of sources) pyodide.FS.writeFile(`${packageDir}/${name}`, text);
  pyodide.runPython(GLUE);
  const versions = JSON.parse(pyodide.globals.get("VERSIONS"));
  versions.pyodide = pyodide.version;
  return { handle: pyodide.globals.get("handle"), versions };
}

const booting = boot();

booting.then(
  ({ versions }) => self.postMessage({ type: "ready", versions }),
  (error) => self.postMessage({ type: "failed", message: String(error?.message ?? error) }),
);

self.onmessage = async (event) => {
  const { id, type, input, base } = event.data;
  let python;
  try {
    python = await booting;
  } catch {
    return; // "failed" was already reported once; nothing can run.
  }
  let data;
  try {
    data = JSON.parse(python.handle(JSON.stringify({ kind: type, input, base })));
  } catch (error) {
    data = { internal_error: String(error?.message ?? error) };
  }
  self.postMessage({ type: "result", id, kind: type, data });
};
