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
document.getElementById("print")?.addEventListener("click", () => window.print());
document.querySelectorAll(".chip").forEach(chip => chip.addEventListener("click", () => {
  document.querySelectorAll(".chip").forEach(c => c.classList.toggle("on", c === chip));
  document.querySelectorAll(".finding").forEach(f =>
    f.hidden = chip.dataset.filter !== "all" && f.dataset.sev !== chip.dataset.filter);
}));
