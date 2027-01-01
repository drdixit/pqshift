// "For you": one decision, one question at a time.
import { button, card, laterLink, link, show } from "./card.js";
import { h, icons, rich } from "./dom.js";
import { attempt, byPath, call, go, groups, kept, liveDraft, store, ui } from "./store.js";
import { text } from "./text.js";
import { startAI } from "./work.js";

const words = text.you;

export function move(draft, at) {
  ui.at = { ...ui.at, [draft.id]: at };
  kept.set("at", ui.at);
  Object.assign(ui, { wish: null, rename: false });
  store.render();
  document.querySelector("main h1")?.focus({ preventScroll: true });
}

export const swap = (item) => item.algorithms.length > 0 && item.becomes.length > 0 && h("p", { class: "swap" }, h("span", {}, item.algorithms.join(", ")), icons.right(), h("strong", {}, item.becomes.join(", ")));
const decide = (kind, draft, more) => attempt(kind, () => call(`/api/${kind}`, { draft: draft.id, reviewer: ui.name.trim(), ...more }));
const nameField = () => h("label", { class: "field" }, h("span", {}, words.name),
  h("input", { name: "reviewer", autocomplete: "name", required: true, value: ui.name, oninput: (event) => { ui.name = event.target.value; } }));

function askAI(item, draft) {
  const { point } = ui.wish;
  const again = store.state.can_draft;
  const send = async (event) => {
    event.preventDefault();
    ui.name = ui.name.trim();
    kept.set("name", ui.name);
    const note = ui.wish.text.trim();
    const reason = note ? (point ? `${note} (${text.you.about} ${point})` : note) : "";
    const restart = again && event.submitter?.name !== "only";
    if (!(await decide("reject", draft, { reason }))) return;
    ui.wish = null;
    if (restart) startAI(item);
    else store.render();
  };
  return h("main", { key: `wish ${draft.id}`, class: "card" }, h("h1", { tabindex: "-1" }, again ? words.wish : words.wishWithoutAI),
    point && h("div", { class: "body" }, h("p", {}, words.about), h("p", { class: "soft" }, rich(point))),
    h("form", { onsubmit: send },
      h("textarea", { name: "reason", rows: 3, required: true, "aria-label": words.wishField, placeholder: words.wishField, value: ui.wish.text, oninput: (event) => { ui.wish.text = event.target.value; } }),
      !ui.name.trim() || ui.rename ? (ui.rename = true, nameField()) : null,
      h("div", { class: "row main-row" }, h("button", { type: "submit", class: "pri", disabled: Boolean(ui.sending) }, again ? words.send : words.rejectStart),
        h("button", { type: "button", class: "sec", onclick: () => { Object.assign(ui, { wish: null, rename: false }); store.render(); } }, words.back)),
      again && h("div", { class: "links" }, h("button", { type: "submit", name: "only", class: "quiet" }, words.only))));
}
const openWish = (point) => () => {
  Object.assign(ui, { wish: { point, text: "" }, rename: !ui.name });
  store.render();
  document.querySelector("main textarea")?.focus();
};

function review(item, draft) {
  const points = draft.look_closely_at;
  const all = points.length + 2;
  const at = Math.min(ui.at[draft.id] || 0, all - 1);
  const links = [link(text.links.code, show("code", item)), link(text.links.details, show("details", item))];
  if (ui.wish) return askAI(item, draft);
  if (at === 0) {
    return card({ key: `${draft.id} 0`, file: item, step: [1, all], title: words.first, body: [swap(item), h("p", {}, words.firstBody)],
      main: button(words.start, () => move(draft, 1)), links: [...links, laterLink(item)] });
  }
  const back = link(words.back, () => move(draft, at - 1));
  if (at <= points.length) {
    const point = points[at - 1];
    return card({ key: `${draft.id} ${at}`, file: item, step: [at + 1, all], title: words.ask, body: h("p", { class: "point" }, rich(point)),
      main: button(words.yes, () => move(draft, at + 1)), other: button(words.no, openWish(point), "sec"), links: [...links, back] });
  }
  const passed = draft.checks.filter((check) => check.passed).length;
  const untested = draft.checks.some((check) => check.passed === null);
  const asking = !ui.name.trim() || ui.rename;
  if (asking) ui.rename = true;
  return h("form", { key: `${draft.id} end`, onsubmit: async (event) => {
    event.preventDefault();
    ui.name = ui.name.trim();
    kept.set("name", ui.name);
    ui.rename = false;
    ui.you = item.path; // stay here, so the result shows
    await decide("approve", draft, { sha256: draft.after_sha256 });
  } }, card({ key: "end", file: item, step: [all, all], title: words.end, body: [
    h("ul", { class: "facts" }, h("li", {}, icons.ok(), words.checks(passed)), untested && h("li", {}, icons.skip(), words.noTests)),
    asking ? nameField() : h("p", { class: "soft" }, words.nameKnown(ui.name), " ", link(words.change, () => { ui.rename = true; store.render(); }))],
  main: h("button", { type: "submit", class: "pri", disabled: Boolean(ui.sending) }, words.approve), other: button(store.state.can_draft ? words.sendBack : words.rejectStart, openWish(""), "sec"), links: [...links, back] }));
}

function saving(item, steps) {
  const checks = steps?.find((step) => step.checks)?.checks || [];
  const done = checks.filter((check) => check.state !== "wait" && check.state !== "live").length;
  const apply = steps?.some((step) => step.key === "apply" && step.state === "live");
  return card({ key: `${item.path} saving`, file: item, step: [apply ? checks.length : done, Math.max(checks.length, 1)], busy: true, title: apply ? words.saving : words.checking });
}

function done(item, more) {
  const tasks = liveDraft(item)?.before_release || [];
  return card({ key: `${item.path} done`, file: item, title: words.done,
    body: tasks.length > 0 && h("p", {}, words.tasks(tasks.length)),
    links: tasks.length > 0 && link(ui.steps ? words.hideTasks : words.showTasks, () => { ui.steps = !ui.steps; store.render(); }),
    below: tasks.length > 0 && ui.steps && h("ol", { class: "tasks" }, tasks.map((task) => h("li", {}, rich(task)))),
    main: more ? button(words.next, () => go("you", { you: null })) : button(words.toAI, () => go("ai", { ai: null })) });
}

export function youScreen() {
  const { state } = store;
  const { you, working } = groups();
  const chosen = byPath(ui.you);
  if (chosen && ui.sending === "approve") return saving(chosen, state.approving[chosen.path]);
  if (chosen?.upgraded) return done(chosen, you.length > 0);
  const item = you.includes(chosen) ? chosen : you[0];
  if (!item) {
    return card({ key: "none", title: words.none, body: h("p", {}, working.length ? words.noneWorking(working.length) : words.noneBody),
      main: button(working.length ? words.toWork : words.toAI, () => go("ai", { ai: working[0]?.path || null })) });
  }
  ui.you = item.path;
  if (state.approving[item.path]) return saving(item, state.approving[item.path]);
  const job = state.jobs[item.path];
  const draft = liveDraft(item);
  const again = { main: button(text.ai.again, () => startAI(item)), links: [link(text.links.details, show("details", item)), laterLink(item)] };
  if (job?.error) return card({ key: `${item.path} stopped`, file: item, title: words.stopped, body: [h("p", {}, words.stoppedBody), h("p", { class: "output soft" }, job.error)], ...again });
  if (draft.status === "failed") return card({ key: `${draft.id} failed`, file: item, title: words.failed, body: h("p", {}, words.failedBody(draft.attempts)), ...again });
  return review(item, draft);
}
