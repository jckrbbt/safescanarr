// Scan button wiring (round-7 fix 5): the launch marker is not proof of a
// running scan — the button follows the status endpoint, never the launch —
// and Stop's refusal (a restore in progress) or "not_running" is shown, not
// swallowed. Also: a failed approve/reject shows the per-item reasons
// (round-7 fix 2), and a failed delivery leaves a notice on the item.
import { readFileSync } from "node:fs";
import { URL } from "node:url";
import vm from "node:vm";

const src = readFileSync(new URL("../../web/static/app.js", import.meta.url), "utf8");

function harness(fetchImpl) {
  const nodes = {
    "scan-btn": { innerHTML: "", className: "" },
  };
  const document = {
    querySelector: () => null,
    getElementById: (id) => nodes[id] || null,
    createElement: () => ({ style: {}, classList: { add() {}, toggle() {} },
                            setAttribute() {}, appendChild() {}, addEventListener() {} }),
    body: { appendChild() {} },
    addEventListener: () => {},
  };
  const sandbox = {
    document, console, navigator: {},
    setInterval: () => 0, clearInterval: () => {},
    setTimeout: (fn) => 0,
    localStorage: { getItem: () => null, setItem() {} },
    matchMedia: () => ({ matches: false }),
    URLSearchParams: class { get() { return null; } },
  };
  sandbox.window = sandbox;
  sandbox.window.location = { href: "/" };
  sandbox.window.matchMedia = sandbox.matchMedia;
  sandbox.window.fetch = fetchImpl;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(src, ctx, { filename: "app.js" });
  const toasts = [];
  Object.assign(sandbox, { toast(msg) { toasts.push(msg); } });
  return { ctx, nodes, toasts, sandbox };
}

async function run() {
  // Launch: "spawned" is not proof of a running scan (round-7 fix 5).
  {
    const calls = [];
    let statusCalls = 0;
    const { ctx, nodes, toasts } = harness(async (url) => {
      calls.push(url);
      if (url === "/api/scan" && statusCalls === 0) return { ok: true, status: 200, json: async () => ({ status: "spawned", pid: 4242 }) };
      if (url === "/api/scan/status") { statusCalls += 1; return { ok: true, status: 200, json: async () => ({ running: false }) }; }
      throw new Error(url);
    });
    await vm.runInContext("toggleScan()", ctx);
    await new Promise(setImmediate);
    if (!/Scan launched/.test(toasts[0] || "")) throw new Error("FAIL: no launch toast");
    if (/starts once admitted/.test(toasts[0])) throw new Error("FAIL: the launch toast still promises the scan starts");
    if (vm.runInContext("scanRunning", ctx) !== false)
      throw new Error("FAIL: the button switched to Stop on the launch alone");
    if (statusCalls < 1) throw new Error("FAIL: the status endpoint was not consulted after the launch");
    if (!/Run Scan Now/.test(nodes["scan-btn"].innerHTML))
      throw new Error("FAIL: the button did not follow the status endpoint: " + nodes["scan-btn"].innerHTML);
    console.log("OK a launch does not claim a running scan; the button follows the status endpoint");
  }
  // Stop refused by a restore (409): the message is shown, the button keeps "Stop".
  {
    const { ctx, nodes, toasts } = harness(async (url) => {
      if (url === "/api/scan/stop") return { ok: false, status: 409, json: async () => ({ status: "error", message: "a database restore is in progress; retry once it finishes" }) };
      throw new Error(url);
    });
    vm.runInContext("scanRunning = true", ctx);
    await vm.runInContext("toggleScan()", ctx);
    await new Promise(setImmediate);
    if (!/database restore is in progress/.test(toasts[0] || ""))
      throw new Error("FAIL: Stop's restore deferral was not surfaced: " + toasts);
    if (vm.runInContext("scanRunning", ctx) !== true)
      throw new Error("FAIL: a refused stop must not claim the scan is stopping");
    console.log("OK Stop's restore deferral is shown and the scan is still reported running");
  }
  // Stop answered not_running.
  {
    const { ctx, toasts } = harness(async (url) => {
      if (url === "/api/scan/stop") return { ok: true, status: 200, json: async () => ({ status: "not_running" }) };
      throw new Error(url);
    });
    vm.runInContext("scanRunning = true", ctx);
    await vm.runInContext("toggleScan()", ctx);
    if (!/No scan is running/.test(toasts[0] || "")) throw new Error("FAIL: " + toasts);
    console.log("OK Stop answered not_running is shown");
  }
  // A failed approve shows the per-item reasons (round-7 fix 2).
  {
    const { ctx, toasts } = harness(async () => ({ ok: false, status: 409, json: async () => ({
      status: "error", approved: [], queued: [], failed: [["clip", "the source in place is not the analyzed version (replaced since the scan, or no scan hash on record); the quarantine copy is kept"]] }) }));
    await vm.runInContext('performAction("approve", ["clip"])', ctx);
    if (!/clip: the source in place is not the analyzed version/.test(toasts[0] || ""))
      throw new Error("FAIL: the per-item failure reason was not shown: " + toasts);
    console.log("OK a failed decision shows the per-item reason");
  }
  // A recorded failure newer than the row's last state change is a notice on the item.
  if (!/Last action failed — see Logs/.test(src) || !/sheet\.last_error/.test(src))
    throw new Error("FAIL: the item does not carry the last-error notice");
  if (!/Approving does not delete this copy/.test(src) || !/Approve \(copy kept\)/.test(src))
    throw new Error("FAIL: the retained-copy chip or the approve button still promises deletion on approve");
  if (!/Redundant copy kept at/.test(src) || !/confirmRemoveCopy/.test(src)
      || !/\/api\/sheets\/remove-redundant-copy/.test(src))
    throw new Error("FAIL: the redundant copy is not surfaced with its explicit removal action");
  console.log("OK the item carries a last-error notice; approve keeps a retained copy (redundant) with an explicit removal action");
  {
    // An approval that kept a redundant copy reports its path; an unapplied
    // decision is never acknowledged as done (round 8).
    const { ctx, toasts } = harness(async () => ({ ok: true, status: 200, json: async () => ({
      status: "ok", approved: ["clip"], queued: [], failed: [],
      redundant: [{ stem: "clip", path: "/q/clip.mkv" }] }) }));
    await vm.runInContext('performAction("approve", ["clip"])', ctx);
    if (!/Redundant copy kept at \/q\/clip\.mkv/.test(toasts.join(" | ")))
      throw new Error("FAIL: the kept redundant copy's path was not shown: " + toasts);
    const r2 = harness(async () => ({ ok: false, status: 409, json: async () => ({
      status: "error", approved: [], queued: [], failed: [],
      unapplied: [["clip", "the row changed while the decision was carried out"]] }) }));
    await vm.runInContext('performAction("approve", ["clip"])', r2.ctx);
    if (!/Error: clip: the row changed while the decision was carried out/.test(r2.toasts[0] || ""))
      throw new Error("FAIL: an unapplied decision was not surfaced: " + r2.toasts);
    console.log("OK a kept redundant copy and an unapplied decision are surfaced");
  }
  console.log("ALL OK");
}

run().catch((e) => { console.error(e.message || e); process.exit(1); });
