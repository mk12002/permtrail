// Runs the released permtrail package in the visitor's browser (Python compiled to WebAssembly).
// This worker downloads Python and the package, and never uploads anything.
// Bump PERMTRAIL on each release; tests/test_space.py checks it.
import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const PERMTRAIL = "0.1.0";

async function start() {
  const py = await loadPyodide();
  await py.loadPackage("micropip");
  await py.pyimport("micropip").install(`permtrail==${PERMTRAIL}`);
  const source = await fetch(new URL("./permtrail_demo.py", import.meta.url));
  if (!source.ok) throw new Error(`permtrail_demo.py: HTTP ${source.status}`);
  py.FS.writeFile("/home/pyodide/permtrail_demo.py", await source.text());
  const demo = py.pyimport("permtrail_demo");
  postMessage({ type: "ready" });
  return demo;
}

const ready = start();
ready.catch((error) => postMessage({ type: "failed", error: String(error) }));

onmessage = async ({ data: { id, text } }) => {
  try {
    postMessage({ type: "result", id, ...JSON.parse((await ready).scan_text(text)) });
  } catch (error) {
    postMessage({ type: "result", id, error: String(error) });
  }
};
