// Stats page wiring (round-3 fix 8): the "Missing files" count and the
// section's visibility must derive from the SAME /api/sheets?state=missing
// response that renders the list — never from /api/stats — so the number
// shown cannot drift from the rows shown.
import { readFileSync } from "node:fs";
import { URL } from "node:url";
import vm from "node:vm";

const src = readFileSync(new URL("../../web/static/app.js", import.meta.url), "utf8");

function makeHarness({ missingRows, statsMissing }) {
  const nodes = {
    "missing-list":   { innerHTML: "" },
    "missing-count":  { textContent: "?" },
    "missing-section": { style: { display: "unset" } },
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
  sandbox.window.fetch = async (url) => ({
    ok: true, status: 200,
    json: async () => {
      if (url === "/api/sheets?state=missing") return missingRows;
      if (url === "/api/stats") return { pending: 1, approved: 2, quarantined: 0, rejected: 0, missing: statsMissing };
      return {};
    },
  });
  const ctx = vm.createContext(sandbox);
  vm.runInContext(src, ctx, { filename: "app.js" });
  return { ctx, nodes };
}

async function run() {
  // /api/stats claims 7 missing, the list response has 2 rows: the list wins.
  {
    const { ctx, nodes } = makeHarness({ statsMissing: 7,
      missingRows: [{ source_path: "/tv/a.mkv", review_state: "approved" },
                    { source_path: "/tv/b.mkv", review_state: "pending" }] });
    await vm.runInContext("loadStats()", ctx);
    if (nodes["missing-count"].textContent !== "?")
      throw new Error("FAIL: loadStats wrote the missing count from /api/stats");
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-count"].textContent !== 2)
      throw new Error("FAIL: missing-count=" + nodes["missing-count"].textContent + " (expected the list length 2)");
    if (nodes["missing-section"].style.display !== "")
      throw new Error("FAIL: section hidden with rows present");
    if ((nodes["missing-list"].innerHTML.match(/stat-row-label/g) || []).length !== 2)
      throw new Error("FAIL: list did not render 2 rows");
    // A later loadStats still must not overwrite the authoritative count.
    await vm.runInContext("loadStats()", ctx);
    if (String(nodes["missing-count"].textContent) !== "2")
      throw new Error("FAIL: loadStats overwrote the list-derived count");
    console.log("OK count+visibility from the list response, not /api/stats");
  }
  // Newly nonzero list on navigation: the section must show.
  {
    const { ctx, nodes } = makeHarness({ statsMissing: 0,
      missingRows: [{ source_path: "/tv/c.mkv", review_state: "approved" }] });
    nodes["missing-section"].style.display = "none";
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-section"].style.display !== "" || nodes["missing-count"].textContent !== 1)
      throw new Error("FAIL: newly nonzero list did not reveal the section");
    console.log("OK newly nonzero list reveals the section without loadStats");
  }
  // Empty list: hidden, count 0.
  {
    const { ctx, nodes } = makeHarness({ statsMissing: 5, missingRows: [] });
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-section"].style.display !== "none" || nodes["missing-count"].textContent !== 0)
      throw new Error("FAIL: empty list must hide the section and show 0");
    console.log("OK empty list hides the section");
  }
  // Purge modal: qualified sheet wording (rejected sheets stay as audit trail).
  if (!/sheet of a rejected record stays as the audit trail/.test(src))
    throw new Error("FAIL: purge modal does not qualify which sheets are removed");
  if (/removed only by the purge\b/.test(src) && !/Clean Database/.test(src))
    throw new Error("FAIL: purge presented as the only removal path");
  if (!/never touches media files/.test(src))
    throw new Error("FAIL: purge modal must say it does not touch media files");
  console.log("OK purge modal wording qualified");

  // Round-4 fix 6: on a list-fetch failure rows, count and visibility are
  // cleared TOGETHER and purge is disabled; one list refresh after a purge.
  {
    const nodes = {
      "missing-list":    { innerHTML: "" },
      "missing-count":   { textContent: "?" },
      "missing-section": { style: { display: "unset" } },
      "missing-result":  { textContent: "", className: "" },
      "missing-purge":   { disabled: false },
      "stats-content":   { innerHTML: "" },
      "stats-state":     { innerHTML: "", className: "" },
    };
    const requests = [];
    let failList = false;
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
    sandbox.window.fetch = async (url) => {
      requests.push(url);
      if (url === "/api/sheets?state=missing") {
        if (failList) throw new Error("injected list failure");
        return { ok: true, status: 200, json: async () => [{ source_path: "/tv/a.mkv", review_state: "approved" }] };
      }
      if (url === "/api/stats") return { ok: true, status: 200, json: async () => ({ pending: 0, approved: 0, quarantined: 0, rejected: 0, missing: 1 }) };
      if (url === "/api/stats/full") return { ok: true, status: 200, json: async () => ({}) };
      if (url === "/api/missing/purge") return { ok: true, status: 200, json: async () => ({ status: "ok", removed: 1, sheets: 0, skipped: 0, refused: [] }) };
      throw new Error(url);
    };
    const ctx = vm.createContext(sandbox);
    let modal;
    vm.runInContext(src, ctx, { filename: "app.js" });
    // The stats page itself is not under test here: stub its rendering and
    // the modal (the app's own declarations must be replaced AFTER the
    // script ran, or they would overwrite the stubs).
    Object.assign(sandbox, {
      showModal(...args) { modal = args; }, closeModal() {},
      renderState() {}, clearState() {},
    });
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-count"].textContent !== 1 || nodes["missing-section"].style.display !== "")
      throw new Error("FAIL: nonempty list not shown");
    // The list fetch fails: all three cleared together, purge disabled, notice shown.
    failList = true;
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-list"].innerHTML !== "" || nodes["missing-count"].textContent !== "0" ||
        nodes["missing-section"].style.display !== "none")
      throw new Error("FAIL: failed fetch must clear rows, count and visibility together");
    if (nodes["missing-purge"].disabled !== true)
      throw new Error("FAIL: failed fetch must disable purge");
    if (!/Could not load the missing list/.test(nodes["missing-result"].textContent))
      throw new Error("FAIL: no notice about the failed list load");
    // Loaded again: purge re-enabled.
    failList = false;
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-purge"].disabled !== false)
      throw new Error("FAIL: purge must be re-enabled once the list loads");
    // A purge refreshes the list exactly once.
    requests.length = 0;
    await vm.runInContext("purgeMissing()", ctx);
    await modal[2]();
    await new Promise(setImmediate);
    const listFetches = requests.filter((u) => u === "/api/sheets?state=missing").length;
    if (listFetches !== 1)
      throw new Error("FAIL: expected one missing-list refresh after purge, got " + listFetches);
    console.log("OK failed fetch clears rows/count/visibility together and disables purge; one list refresh after purge");
    const purges = () => requests.filter((u) => u === "/api/missing/purge").length;

    // Round-5b fix 3: a confirmation opened before the list refreshed (here:
    // the row set changed meanwhile) must not purge rows the operator has
    // not seen; one over an unchanged list still goes through.
    requests.length = 0;
    await vm.runInContext("loadMissingList()", ctx);
    await vm.runInContext("purgeMissing()", ctx);
    await vm.runInContext("loadMissingList()", ctx);        // refreshed while the modal is open
    await modal[2]();                                        // the operator confirms the stale modal
    await new Promise(setImmediate);
    if (purges() !== 0)
      throw new Error("FAIL: a stale purge confirmation sent a purge");
    if (!/Not purged: the missing list changed since this confirmation was shown/.test(nodes["missing-result"].textContent))
      throw new Error("FAIL: the stale confirmation must say why nothing was purged");
    // A FAILED refresh while the modal is open invalidates it the same way.
    failList = true;
    await vm.runInContext("purgeMissing()", ctx);
    await vm.runInContext("loadMissingList()", ctx);
    await modal[2]();
    await new Promise(setImmediate);
    if (purges() !== 0)
      throw new Error("FAIL: a confirmation over a list that failed to refresh sent a purge");
    failList = false;
    await vm.runInContext("loadMissingList()", ctx);
    await vm.runInContext("purgeMissing()", ctx);
    await modal[2]();
    await new Promise(setImmediate);
    if (purges() !== 1)
      throw new Error("FAIL: a confirmation over an unchanged list must purge (got " + purges() + ")");
    console.log("OK stale purge confirmation (refreshed, changed or failed list) never purges; an unchanged one does");
  }
  // Round-6 fix 6: invalidate at refresh START, reject superseded responses,
  // confirm the exact rows (path + revision), and clear the notice on
  // recovery.
  {
    const nodes = {
      "missing-list":    { innerHTML: "" },
      "missing-count":   { textContent: "?" },
      "missing-section": { style: { display: "unset" } },
      "missing-result":  { textContent: "", className: "" },
      "missing-purge":   { disabled: false },
      "stats-content":   { innerHTML: "" },
      "stats-state":     { innerHTML: "", className: "" },
    };
    const oldRows = [{ source_path: "/tv/old.mkv", review_state: "approved", revision: 4, incarnation: "inc-old" }];
    const newRows = [{ source_path: "/tv/new1.mkv", review_state: "pending", revision: 7, incarnation: "inc-new1" },
                     { source_path: "/tv/new2.mkv", review_state: "approved", revision: 8, incarnation: "inc-new2" }];
    let failList = false, hold = null, calls = 0;
    const purgeBodies = [];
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
    sandbox.window.fetch = async (url, opts) => {
      if (url === "/api/sheets?state=missing") {
        calls += 1;
        if (failList) throw new Error("injected list failure");
        if (hold && calls === 1) await new Promise((resolve) => { hold = resolve; });
        const rows = calls === 1 ? oldRows : newRows;
        return { ok: true, status: 200, json: async () => rows };
      }
      if (url === "/api/missing/purge") {
        purgeBodies.push(opts && opts.body);
        return { ok: true, status: 200, json: async () => ({ status: "ok", removed: 1, sheets: 0, skipped: 0, refused: [] }) };
      }
      if (url === "/api/stats") return { ok: true, status: 200, json: async () => ({ pending: 0, approved: 0, quarantined: 0, rejected: 0, missing: 1 }) };
      if (url === "/api/stats/full") return { ok: true, status: 200, json: async () => ({}) };
      throw new Error(url);
    };
    const ctx = vm.createContext(sandbox);
    let modal, modals = 0;
    vm.runInContext(src, ctx, { filename: "app.js" });
    Object.assign(sandbox, {
      showModal(...args) { modal = args; modals += 1; }, closeModal() {},
      renderState() {}, clearState() {},
    });

    // A superseded (slower, OLDER) response must never overwrite a newer
    // load's rows: the epoch bumps at refresh START.
    const pOld = vm.runInContext("loadMissingList()", ctx);   // held below
    const pNew = vm.runInContext("loadMissingList()", ctx);   // completes first
    await pNew;
    await new Promise(setImmediate);
    if (nodes["missing-count"].textContent !== newRows.length)
      throw new Error("FAIL: the newer load did not win");
    hold && hold();                                          // release the old fetch
    await pOld;
    await new Promise(setImmediate);
    if (String(nodes["missing-count"].textContent) !== String(newRows.length))
      throw new Error("FAIL: the superseded response overwrote the newer rows");
    if (nodes["missing-list"].innerHTML.indexOf("/tv/old.mkv") >= 0)
      throw new Error("FAIL: the stale rows were rendered");
    console.log("OK a superseded (slower, older) response is discarded");

    // The reviewer's pending-refresh probe: a refresh STARTS while the
    // confirmation modal is open, the operator confirms BEFORE it
    // completes — nothing may be purged.
    calls = 1;                                                // the next list fetch is held
    hold = null;
    sandbox.window.fetch = async (url, opts) => {
      if (url === "/api/sheets?state=missing") {
        calls += 1;
        if (failList) throw new Error("injected list failure");
        if (calls === 1) { await new Promise((resolve) => { hold = resolve; }); }
        return { ok: true, status: 200, json: async () => newRows };
      }
      if (url === "/api/missing/purge") {
        purgeBodies.push(opts && opts.body);
        return { ok: true, status: 200, json: async () => ({ status: "ok", removed: 1, sheets: 0, skipped: 0, refused: [] }) };
      }
      if (url === "/api/stats") return { ok: true, status: 200, json: async () => ({ pending: 0, approved: 0, quarantined: 0, rejected: 0, missing: 1 }) };
      if (url === "/api/stats/full") return { ok: true, status: 200, json: async () => ({}) };
      throw new Error(url);
    };
    await vm.runInContext("purgeMissing()", ctx);
    vm.runInContext("loadMissingList()", ctx);                // starts: epoch bumps at once
    await modal[2]();                                          // confirmed while it is pending
    await new Promise(setImmediate);
    if (purgeBodies.length !== 0)
      throw new Error("FAIL: a confirmation over a pending refresh sent a purge");
    hold && hold();
    await new Promise(setImmediate);
    if (purgeBodies.length !== 0)
      throw new Error("FAIL: the completed changed refresh still allowed the stale confirmation");
    console.log("OK a confirmation over a refresh that started meanwhile purges nothing");

    // The purge request carries the exact confirmed rows (path + revision +
    // incarnation — round 7: the row identity never matches a different
    // record of the same path).
    await vm.runInContext("loadMissingList()", ctx);
    await vm.runInContext("purgeMissing()", ctx);
    await modal[2]();
    await new Promise(setImmediate);
    if (purgeBodies.length !== 1)
      throw new Error("FAIL: expected one purge, got " + purgeBodies.length);
    const sent = JSON.parse(purgeBodies[0]);
    if (!sent || !Array.isArray(sent.rows) || sent.rows.length !== newRows.length)
      throw new Error("FAIL: the purge body does not carry the confirmed rows");
    for (const r of newRows) {
      const match = sent.rows.find((x) => x.path === r.source_path);
      if (!match || match.revision !== r.revision || match.incarnation !== r.incarnation)
        throw new Error("FAIL: a confirmed row is missing or carries the wrong revision/incarnation");
    }
    console.log("OK the purge request carries the confirmed rows (path + revision + incarnation)");

    // Round-7 fix 6: NO new confirmation may be opened over rows that a
    // load is about to replace (the reviewer's probe: a refresh is pending
    // and the operator clicks purge — the old rows are still on screen).
    let release = null;
    sandbox.window.fetch = async (url, opts) => {
      if (url === "/api/sheets?state=missing") {
        await new Promise((resolve) => { release = resolve; });   // pends until released
        return { ok: true, status: 200, json: async () => newRows };
      }
      if (url === "/api/missing/purge") {
        purgeBodies.push(opts && opts.body);
        return { ok: true, status: 200, json: async () => ({ status: "ok", removed: 1, sheets: 0, skipped: 0, refused: [] }) };
      }
      if (url === "/api/stats") return { ok: true, status: 200, json: async () => ({ pending: 0, approved: 0, quarantined: 0, rejected: 0, missing: 1 }) };
      if (url === "/api/stats/full") return { ok: true, status: 200, json: async () => ({}) };
      throw new Error(url);
    };
    const before = modals, bodiesBefore = purgeBodies.length;
    const pending = vm.runInContext("loadMissingList()", ctx);     // starts and pends
    await new Promise(setImmediate);
    await vm.runInContext("purgeMissing()", ctx);                   // clicked while it pends
    if (modals !== before)
      throw new Error("FAIL: a purge confirmation was opened while the list was loading");
    if (!/the missing list is loading/.test(nodes["missing-result"].textContent))
      throw new Error("FAIL: the purge during a load must say why nothing was purged");
    if (purgeBodies.length !== bodiesBefore)
      throw new Error("FAIL: a purge was sent during a load");
    release();                                                      // the load lands
    await pending;
    await new Promise(setImmediate);
    await vm.runInContext("purgeMissing()", ctx);                   // now it opens again
    if (modals !== before + 1)
      throw new Error("FAIL: the purge confirmation must open once the list has loaded");
    await modal[2]();
    await new Promise(setImmediate);
    if (purgeBodies.length !== bodiesBefore + 1)
      throw new Error("FAIL: the confirmation over the loaded list must purge");
    console.log("OK no purge confirmation while the missing list is loading; it opens once loaded");

    // A failed load's refusal notice is cleared on recovery.
    sandbox.window.fetch = async (url, opts) => {
      if (url === "/api/sheets?state=missing") {
        if (failList) throw new Error("injected list failure");
        return { ok: true, status: 200, json: async () => newRows };
      }
      if (url === "/api/missing/purge") {
        purgeBodies.push(opts && opts.body);
        return { ok: true, status: 200, json: async () => ({ status: "ok", removed: 1, sheets: 0, skipped: 0, refused: [] }) };
      }
      if (url === "/api/stats") return { ok: true, status: 200, json: async () => ({ pending: 0, approved: 0, quarantined: 0, rejected: 0, missing: 1 }) };
      if (url === "/api/stats/full") return { ok: true, status: 200, json: async () => ({}) };
      throw new Error(url);
    };
    failList = true;
    await vm.runInContext("loadMissingList()", ctx);
    if (!/Could not load the missing list/.test(nodes["missing-result"].textContent))
      throw new Error("FAIL: no refusal notice after the failed load");
    failList = false;
    await vm.runInContext("loadMissingList()", ctx);
    if (nodes["missing-result"].textContent !== "" ||
        nodes["missing-result"].className !== "test-result")
      throw new Error("FAIL: the refusal notice was not cleared on recovery");
    if (nodes["missing-purge"].disabled !== false)
      throw new Error("FAIL: purge not re-enabled on recovery");
    console.log("OK the refusal notice is cleared on recovery");
  }
  console.log("ALL OK");
}

run().catch((e) => { console.error(e.message || e); process.exit(1); });
