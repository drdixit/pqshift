// What the page knows, how it asks the server, and what the person can do.
import { text } from "./text.js";

export const page = document.body.dataset;
const BLANK = { project: null, ai: null, ai_setup: {}, ai_login: {}, ai_triage: {}, items: [], log: [], jobs: {}, approving: {}, aside: [], opening: {}, milestones: null };

// Small things worth keeping between visits. The page works the same without them.
export const kept = {
  get(name, otherwise) {
    try { return JSON.parse(localStorage.getItem(`pqshift.${name}`)) ?? otherwise; } catch { return otherwise; }
  },
  set(name, value) {
    try { localStorage.setItem(`pqshift.${name}`, JSON.stringify(value)); } catch { /* private window */ }
  },
};

export const store = { state: null, render() {} };

const TABS = ["you", "ai", "status", "settings"];
const tabInAddress = () => TABS.find((tab) => location.hash === `#${tab}`) || null;

export const ui = {
  tab: tabInAddress(), // which of the four places is open
  you: null, ai: null, // the file on show in "For you" and "For AI"
  at: kept.get("at", {}), // how far someone is with a decision, per draft
  wish: null, // the instruction someone writes for AI: { point, text }
  sheet: null, // the code or the details, over everything else
  open: new Map(), // which sections the person opened or closed
  steps: false,
  name: kept.get("name", ""), rename: false,
  later: kept.get("aside", {}), // files put off, per project
  tests: null, notice: "", undo: null, sending: "", copied: "",
};

let timer = null;
let misses = 0;
let epoch = 0;
let nextSend = 0;
const activeSends = [];

export async function call(path, body) {
  const options = body && {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Pqshift-Token": page.token },
    body: JSON.stringify(body),
  };
  let response, data;
  try {
    response = await fetch(path, options);
    data = await response.json();
  } catch {
    throw new Error(text.offline);
  }
  if (!response.ok) throw new Error(data.error || text.failedRequest(response.status));
  return data;
}

export const signingIn = (now) => Boolean(now.ai_login?.running || now.ai_setup?.running);
const isBusy = (now) => now.opening.running || signingIn(now) || now.ai_triage?.running
  || Object.values(now.jobs).some((job) => job.running) || Object.keys(now.approving || {}).length > 0;

export async function refresh() {
  const mine = ++epoch;
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
  try {
    const fresh = await call("/api/state");
    if (mine !== epoch) return;
    store.state = { ...BLANK, ...fresh };
    ui.notice = ui.notice === text.offline ? "" : ui.notice;
    remember();
  } catch (error) {
    if (mine !== epoch) return;
    ui.notice = error.message;
  }
  store.render();
  follow();
}

// While something runs, ask how far it is. When something ends, load everything again.
function follow() {
  const { state } = store;
  if (timer || !state || !(isBusy(state) || ui.sending === "approve")) return;
  const scheduled = setTimeout(async () => {
    const mine = epoch;
    let now;
    try {
      now = await call("/api/jobs");
      if (mine !== epoch) {
        if (timer === scheduled) timer = null;
        return;
      }
      if (misses) ui.notice = "";
      misses = 0;
    } catch (error) {
      if (timer === scheduled) timer = null;
      if (mine !== epoch) return;
      misses += 1;
      if (misses === 3) ui.notice = error.message;
      store.render();
      follow();
      return;
    }
    if (timer === scheduled) timer = null;
    if (mine !== epoch) return;
    const before = store.state;
    const ended = (before.opening.running && !now.opening.running)
      || (signingIn(before) && !signingIn(now))
      || (before.ai_triage?.running && !now.ai_triage?.running)
      || Object.keys(before.jobs).some((path) => before.jobs[path].running && !now.jobs[path]?.running)
      || Object.keys(before.approving).some((path) => !now.approving[path]);
    const failed = before.opening.running && now.opening.error;
    Object.assign(before, now);
    if (failed && before.project) ui.notice = now.opening.error;
    if (ended) return refresh();
    store.render();
    follow();
  }, 800);
  timer = scheduled;
}

/** Do something the person asked for, and say so if it fails. */
export async function attempt(kind, work) {
  const id = ++nextSend;
  activeSends.push({ id, kind });
  Object.assign(ui, { notice: "", undo: null, sending: kind });
  store.render();
  follow();
  let worked = true;
  try {
    await work();
  } catch (error) {
    ui.notice = error.message;
    worked = false;
  }
  const at = activeSends.findIndex((entry) => entry.id === id);
  if (at >= 0) activeSends.splice(at, 1);
  ui.sending = activeSends.at(-1)?.kind || "";
  await refresh();
  return worked;
}

export const ai = {
  choose: (provider) => attempt("ai", () => call("/api/ai/choose", { provider })),
  login: (provider, noBrowser) => attempt("login", () => call("/api/ai/login", { provider, no_browser: noBrowser, auto_install: true })),
  submitCode: (code, loginId) => attempt("code", () => call("/api/ai/login/code", { code, login_id: loginId || "" })),
  cancel: () => attempt("cancel", () => call("/api/ai/login/cancel", { login_id: store.state.ai_login?.login_id || "" })),
  async copy(value) {
    try {
      await navigator.clipboard.writeText(value);
      Object.assign(ui, { copied: value, notice: "" });
    } catch {
      ui.notice = text.settings.noCopy;
    }
    store.render();
  },
};

// Places

/** Go to one of the four places. The address follows, so the back button works. */
export function go(tab, change = {}) {
  Object.assign(ui, { tab, sheet: null, wish: null, steps: false, notice: "", undo: null }, change);
  if (location.hash !== (tab ? `#${tab}` : "")) history.pushState(null, "", tab ? `#${tab}` : location.pathname);
  store.render();
  document.querySelector("main h1")?.focus({ preventScroll: true });
  scrollTo(0, 0);
}
addEventListener("popstate", () => { Object.assign(ui, { tab: tabInAddress(), sheet: null, wish: null }); store.render(); });

export async function openProject(target) {
  const worked = await attempt("open", () => call("/api/open", { target }));
  if (!worked) return;
  Object.assign(ui, { tab: null, you: null, ai: null, sheet: null, wish: null, steps: false, tests: null });
  history.replaceState(null, "", location.pathname);
  if (store.state?.project && !store.state.opening?.running && store.state.opening?.error) {
    ui.notice = store.state.opening.error;
  }
  store.render();
}

export const recents = () => kept.get("recents", []);
export const forget = (target) => { kept.set("recents", recents().filter((each) => each.target !== target)); store.render(); };
function remember() {
  const { project, opening } = store.state;
  if (!project || opening.running || opening.error || !opening.target) return;
  kept.set("recents", [{ target: opening.target, name: project, time: Date.now() }, ...recents().filter((each) => each.target !== opening.target)].slice(0, 3));
}

// Files

export const liveDraft = (item) => {
  const draft = item.draft;
  return draft && draft.status !== "rejected" && !(draft.status === "approved" && !item.upgraded) ? draft : null;
};
const putOff = () => ui.later[store.state.project] || [];

/** Who has to do something with a file: "you", AI ("working", "now", "next", "rest"), or nobody ("done", "later"). */
export function place(item) {
  const { state } = store;
  if (state.approving[item.path]) return "you";
  if (state.jobs[item.path]?.running) return "working";
  if (item.upgraded) return "done";
  if (putOff().includes(item.path)) return "later";
  if (state.jobs[item.path]?.error || liveDraft(item)) return "you";
  return { "Fix now": "now", "Fix next": "next" }[item.band] || "rest";
}

export function groups() {
  const found = { you: [], working: [], now: [], next: [], rest: [], done: [], later: [] };
  for (const item of store.state.items) found[place(item)].push(item);
  return found;
}
export const byPath = (path) => store.state.items.find((item) => item.path === path);

export function later(item, off) {
  const { project } = store.state;
  const { tab } = ui;
  ui.later = { ...ui.later, [project]: putOff().filter((path) => path !== item.path).concat(off ? item.path : []) };
  kept.set("aside", ui.later);
  if (!off) return go(place(item) === "you" ? "you" : "ai", place(item) === "you" ? { you: item.path } : { ai: item.path });
  const undo = () => later(item, false);
  go(tab, { you: null, ai: null, notice: text.later(fileName(item)), undo });
  setTimeout(() => { if (ui.undo === undo) { Object.assign(ui, { notice: "", undo: null }); store.render(); } }, 8000);
}

/** The file name, with a folder only when another file has the same name. */
const base = (path) => path.split("/").at(-1);
export function fileName(item) {
  const twins = store.state.items.filter((each) => each !== item && base(each.path) === base(item.path));
  if (!twins.length) return base(item.path);
  const parts = item.path.split("/");
  const folder = parts.slice(0, -1).find((part, at) => twins.every((twin) => twin.path.split("/")[at] !== part));
  if (folder) return `${folder}/${base(item.path)}`;
  for (let size = 2; size <= parts.length; size += 1) {
    const suffix = parts.slice(-size).join("/");
    if (twins.every((twin) => twin.path.split("/").slice(-size).join("/") !== suffix)) return suffix;
  }
  return item.path;
}

// Sections that open and close

export const isOpen = (key, otherwise) => ui.open.get(key) ?? otherwise;
export const flip = (key, to) => { ui.open.set(key, to); store.render(); };
