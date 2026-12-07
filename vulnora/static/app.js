const job = document.getElementById("job");
if (job) {
  const poll = async () => {
    try {
      const data = await (await fetch(`/scan/${job.dataset.id}/status`)).json();
      document.getElementById("bar").value = data.percent;
      document.getElementById("step").textContent = data.step;
      const log = document.getElementById("log");
      if (!log.textContent.endsWith(data.step)) log.textContent += `\n[${String(data.percent).padStart(3)}%] ${data.step}`;
      if (data.state === "done") return location.replace(`/report/${job.dataset.id}`);
      if (data.state === "failed") return;
    } catch (e) { document.getElementById("step").textContent = "Connection lost, retrying"; }
    setTimeout(poll, 800);
  };
  poll();
}
const chat = document.getElementById("chat");
if (chat) {
  const box = document.getElementById("msgs"), history = [];
  const add = (who, text) => {
    const div = document.createElement("div");
    div.className = "msg " + who; div.textContent = text; box.appendChild(div); box.scrollTop = box.scrollHeight; return div;
  };
  const post = async (path, body) => {
    const res = await fetch(chat.dataset.base + path, {
      method: "POST", headers: {"Content-Type": "application/json", "X-Token": chat.dataset.token}, body: JSON.stringify(body)});
    if (!res.ok) throw new Error(res.status === 429 ? "Too many requests. Wait a minute." : "Request failed");
    return res.json();
  };
  const show = (node, data) => { node.textContent = data.reply + (data.note ? `\n\n(${data.note})` : ""); };
  const ask = async (text) => {
    add("user", text);
    const node = add("bot", "Thinking...");
    try { const data = await post("/chat", {message: text, history}); show(node, data);
      history.push({role: "user", text}, {role: "assistant", text: data.reply});
    } catch (e) { node.textContent = e.message; }
  };
  if (chat.dataset.summary === "1") (async () => {
    const node = add("bot", "Reading the report...");
    try { show(node, await post("/summary", {})); } catch (e) { node.textContent = e.message; }
  })();
  document.getElementById("chatform").addEventListener("submit", ev => {
    ev.preventDefault(); const input = document.getElementById("chatinput");
    const text = input.value.trim(); if (text) { input.value = ""; ask(text); }
  });
  chat.querySelectorAll(".chips .chip").forEach(c => c.addEventListener("click", () => ask(c.dataset.q)));
}
const showpw = document.getElementById("showpw");
if (showpw) showpw.addEventListener("click", () => {
  const field = showpw.previousElementSibling, hidden = field.type === "password";
  field.type = hidden ? "text" : "password"; showpw.textContent = hidden ? "Hide" : "Show";
});
const copy = document.getElementById("copy");
if (copy) copy.addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(document.getElementById("gen").textContent); copy.textContent = "Copied"; }
  catch (e) { copy.textContent = "Select and copy"; }
});
document.getElementById("print")?.addEventListener("click", () => window.print());
document.querySelectorAll(".filters .chip").forEach(chip => chip.addEventListener("click", () => {
  document.querySelectorAll(".filters .chip").forEach(c => c.classList.toggle("on", c === chip));
  document.querySelectorAll(".finding").forEach(f =>
    f.hidden = chip.dataset.filter !== "all" && f.dataset.sev !== chip.dataset.filter);
}));

document.querySelectorAll("[data-copy]").forEach(btn => btn.addEventListener("click", async () => {
  const src = document.getElementById(btn.dataset.copy);
  try { await navigator.clipboard.writeText(src.value || src.textContent); btn.textContent = "Copied"; }
  catch (e) { src.select(); btn.textContent = "Select and copy"; }
}));

(() => {
  const splash = document.getElementById("splash");
  if (!splash) return;
  let shown = false;
  try { shown = sessionStorage.getItem("vulnora-intro") === "1"; } catch (e) {}
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (shown) { splash.remove(); return; }
  try { sessionStorage.setItem("vulnora-intro", "1"); } catch (e) {}
  setTimeout(() => {
    splash.classList.add("out");
    setTimeout(() => splash.remove(), 700);
  }, reduced ? 250 : 2200);
  splash.addEventListener("click", () => {
    splash.classList.add("out");
    setTimeout(() => splash.remove(), 700);
  });
})();
