// "For AI": one file, and one button that starts the work. Then the work itself, one step at a time.
import { button, card, laterLink, link, show } from "./card.js";
import { h, rich } from "./dom.js";
import { liveStep, timeline, total } from "./steps.js";
import { attempt, byPath, call, go, groups, place, signingIn, store, ui } from "./store.js";
import { text, took } from "./text.js";

const words = text.ai;
const PARTS = ["read", "think", "write", "check"];
export const testsOn = () => ui.tests ?? Boolean(store.state.run_tests);
/** The change AI or the scan recommends, without the warning that is shown on its own. */
export const advice = (item) => (item.review_note ? item.step.replace(`${item.review_note}. `, "") : item.step);

export function startAI(item) {
  if (!store.state.can_draft) return go("ai", { ai: item.path });
  go("ai", { ai: item.path });
  attempt("draft", async () => { store.state.jobs[item.path] = await call("/api/draft", { path: item.path, run_tests: Boolean(item.tests) && testsOn() }); });
}

function working(item, more) {
  const steps = store.state.jobs[item.path].steps || [];
  const live = liveStep(steps);
  return card({ key: `${item.path} working`, file: item, step: [Math.max(PARTS.indexOf(live?.key), 0) + 1, PARTS.length], busy: true,
    title: words.working[live?.key] || words.begins, body: [h("p", {}, words.wait), h("p", { class: "soft" }, h("time", {}, words.time(took(total(steps)))))],
    main: more && button(words.next, () => go("ai", { ai: more.path }), "sec"),
    links: link(ui.steps ? text.links.noSteps : text.links.steps, () => { ui.steps = !ui.steps; store.render(); }),
    below: ui.steps && timeline(steps, `${item.path} job`) });
}

function noAI(state) {
  if (!state.ai?.providers?.length) return card({ key: "off", title: words.off, body: state.ai?.message && state.ai.message !== `${words.off}.` && h("p", {}, state.ai.message) });
  return card({ key: "signin", title: words.signIn, body: h("p", {}, signingIn(state) ? text.settings.inProgress : words.signInBody),
    main: button(words.signInGo, () => { ui.open.set("settings ai", true); go("settings"); }) });
}

export function aiScreen() {
  const { state } = store;
  const { working: busy, now, next, rest } = groups();
  const waiting = [...now, ...next, ...rest];
  const chosen = byPath(ui.ai);
  const at = chosen && place(chosen);
  if (at === "working") return working(chosen, waiting[0]);
  if (at === "you") {
    if (!state.can_draft && (state.jobs[chosen.path]?.error || chosen.draft?.status === "failed")) return noAI(state);
    return card({ key: `${chosen.path} ready`, file: chosen, title: state.jobs[chosen.path]?.error ? text.you.stopped : chosen.draft?.status === "failed" ? text.you.failed : words.ready,
      main: button(words.decide, () => go("you", { you: chosen.path })), other: waiting[0] && button(words.next, () => go("ai", { ai: waiting[0].path }), "sec") });
  }
  const item = waiting.includes(chosen) ? chosen : waiting[0];
  if (!item) {
    if (busy.length) return working(busy[0]);
    return card({ key: "none", title: words.none, body: h("p", {}, words.noneBody), main: button(words.toStatus, () => go("status")) });
  }
  ui.ai = item.path;
  const links = [link(text.links.details, show("details", item)), laterLink(item)];
  const note = item.review_note && h("p", { class: "you-text" }, `${item.review_note}.`);
  if (!item.draftable) {
    return card({ key: `${item.path} person`, file: item, title: words.person, body: [h("p", {}, words.personBody), note, h("p", {}, rich(advice(item)))], links });
  }
  if (!state.can_draft) return noAI(state);
  const last = item.draft?.status === "rejected" ? item.draft : null;
  return card({ key: `${item.path} start`, file: item, title: words.title, body: [
    last ? [h("p", {}, words.sentBack(last.reviewer)), h("p", { class: "soft" }, last.reason)] : h("p", {}, words.risk(item.algorithms, item.facts?.signs_only)), note],
  main: button(last ? words.again : words.go, () => startAI(item)), links, below: h("p", { class: "soft foot-note" }, words.safe) });
}
