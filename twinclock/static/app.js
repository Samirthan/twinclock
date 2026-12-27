/* TwinClock app. Everything from the server is added with textContent, never as HTML. */
(function () {
  "use strict";

  const byId = (id) => document.getElementById(id);
  const root = document.documentElement;
  let chosenFile = null;
  let aiAvailable = false;

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  async function api(path, body, raw) {
    const options = { headers: {} };
    if (body !== undefined) {
      options.method = "POST";
      options.headers["X-TwinClock"] = "1";
      options.headers["Content-Type"] = raw ? "application/zip" : "application/json";
      options.body = raw ? body : JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(path, options);
    } catch (error) {
      throw new Error("TwinClock is not answering. Is the terminal window still open?");
    }
    const data = await response.json().catch(() => ({ error: "Open TwinClock again with the link from the terminal." }));
    if (!response.ok) throw new Error(data.error || "Something went wrong.");
    return data;
  }

  function message(id, text, good) {
    const box = byId(id);
    box.textContent = text || "";
    box.classList.toggle("hidden", !text);
    box.classList.toggle("good", Boolean(good));
  }

  /* --- theme and clocks --------------------------------------------------- */

  try {
    const saved = localStorage.getItem("twinclock-theme");
    if (saved) root.setAttribute("data-theme", saved);
  } catch (error) { /* storage can be blocked */ }

  byId("theme").addEventListener("click", () => {
    const current = root.getAttribute("data-theme")
      || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = current === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("twinclock-theme", next); } catch (error) { /* ignore */ }
  });

  for (const id of ["ticks-now", "ticks-later"]) {
    for (let hour = 0; hour < 12; hour++) {
      const angle = hour * Math.PI / 6;
      const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
      line.setAttribute("class", "mark");
      line.setAttribute("x1", 60 + 46 * Math.sin(angle));
      line.setAttribute("y1", 60 - 46 * Math.cos(angle));
      line.setAttribute("x2", 60 + 50 * Math.sin(angle));
      line.setAttribute("y2", 60 - 50 * Math.cos(angle));
      byId(id).appendChild(line);
    }
  }

  function tick() {
    const now = new Date();
    const turn = (id, degrees) => byId(id).setAttribute("transform", "rotate(" + degrees + " 60 60)");
    turn("second", now.getSeconds() * 6);
    turn("minute", now.getMinutes() * 6 + now.getSeconds() / 10);
    turn("hour", (now.getHours() % 12) * 30 + now.getMinutes() / 2);
  }
  tick();
  setInterval(tick, 1000);

  /* --- tabs ---------------------------------------------------------------- */

  function showTab() {
    const wanted = location.hash.slice(1);
    const name = ["scan", "site", "history", "settings"].includes(wanted) ? wanted : "scan";
    for (const section of document.querySelectorAll(".tab")) {
      section.classList.toggle("hidden", section.id !== "tab-" + name);
    }
    for (const link of document.querySelectorAll("nav a")) {
      if (link.dataset.tab === name) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    if (name === "history") loadHistory();
  }
  window.addEventListener("hashchange", showTab);

  /* --- status --------------------------------------------------------------- */

  async function loadStatus() {
    const status = await api("/api/status");
    aiAvailable = status.ai;
    byId("days").textContent = status.days_2030.toLocaleString("en-US");
    byId("ai-badge").textContent = status.ai ? "AI agent is on" : "AI agent is off";
    byId("ai-badge").classList.toggle("on", status.ai);
    byId("ai-check").disabled = !status.ai;
    byId("ai-check").checked = status.ai;
    byId("ai-note").textContent = status.ai ? "" : "(add a key in AI settings)";
    byId("ai-status").textContent = status.ai
      ? "The AI agent is on. Model " + status.model + " at " + status.ai_host + "."
      : "The AI agent is off. The rule engine still works without it.";
    byId("fix").disabled = !status.demo;
  }

  /* --- scanning -------------------------------------------------------------- */

  function options() {
    return {
      history: byId("history-check").checked,
      ai: aiAvailable && byId("ai-check").checked,
      data_years: byId("data-years").value,
      migration_years: byId("migration-years").value,
      quantum_years: byId("quantum-years").value,
    };
  }

  function busy(on) {
    for (const id of ["scan-button", "demo", "fix"]) byId(id).disabled = on;
    byId("progress").classList.toggle("hidden", !on);
  }

  async function follow(start) {
    message("scan-message", "");
    byId("log").textContent = "";
    busy(true);
    try {
      const { job } = await start();
      for (;;) {
        const state = await api("/api/job?id=" + encodeURIComponent(job));
        byId("log").replaceChildren(...state.log.map((line) => element("li", line)));
        if (state.state === "done") { location.href = "/report/" + encodeURIComponent(state.report); return; }
        if (state.state === "error") throw new Error(state.error);
        await new Promise((resolve) => setTimeout(resolve, 600));
      }
    } catch (error) {
      busy(false);
      message("scan-message", error.message);
      loadStatus().catch(() => {});
    }
  }

  function chooseFile(file) {
    if (file && !file.name.toLowerCase().endsWith(".zip")) {
      message("scan-message", "Choose a .zip file. To scan a folder, type its path instead.");
      return;
    }
    if (file && file.size > 30000000) {
      message("scan-message", "That ZIP is larger than 30 MB. Scan the folder by typing its path instead.");
      return;
    }
    message("scan-message", "");
    chosenFile = file || null;
    byId("file-name").textContent = chosenFile ? "Ready to scan " + chosenFile.name : "Or drop a .zip of your project here";
    byId("clear-file").classList.toggle("hidden", !chosenFile);
    if (!chosenFile) byId("file").value = "";
  }

  byId("choose").addEventListener("click", () => byId("file").click());
  byId("file").addEventListener("change", (event) => chooseFile(event.target.files[0]));
  byId("clear-file").addEventListener("click", () => chooseFile(null));
  const drop = byId("drop");
  drop.addEventListener("dragover", (event) => { event.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (event) => {
    event.preventDefault();
    drop.classList.remove("over");
    chooseFile(event.dataTransfer.files[0]);
  });
  // A file dropped outside the box must not make the browser open it.
  window.addEventListener("dragover", (event) => event.preventDefault());
  window.addEventListener("drop", (event) => event.preventDefault());

  byId("scan-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const chosen = options();
    if (chosenFile) {
      const query = new URLSearchParams({
        name: chosenFile.name, ai: chosen.ai ? "1" : "0", data_years: chosen.data_years,
        migration_years: chosen.migration_years, quantum_years: chosen.quantum_years,
      });
      follow(() => api("/api/upload?" + query, chosenFile, true));
    } else {
      follow(() => api("/api/scan", Object.assign({ path: byId("path").value }, chosen)));
    }
  });
  byId("demo").addEventListener("click", () => follow(() => api("/api/demo", Object.assign({ action: "create" }, options()))));
  byId("fix").addEventListener("click", () => follow(() => api("/api/demo", Object.assign({ action: "fix" }, options()))));

  async function guard(enable) {
    try {
      const answer = await api("/api/protect", { path: byId("path").value, enable });
      message("scan-message", answer.message, true);
    } catch (error) {
      message("scan-message", error.message);
    }
  }
  byId("guard-on").addEventListener("click", () => guard(true));
  byId("guard-off").addEventListener("click", () => guard(false));

  /* --- website check ---------------------------------------------------------- */

  function issue(kind, title, text) {
    const box = element("div", null, "issue " + kind);
    box.appendChild(element("b", title));
    if (text) box.appendChild(element("span", text));
    return box;
  }

  function showSite(report) {
    const panel = element("div", null, "panel");
    const head = element("div", null, "verdict");
    head.appendChild(element("span", report.grade, "grade large g" + report.grade));
    const words = element("div");
    words.appendChild(element("h2", report.host + (report.port === 443 ? "" : ":" + report.port)));
    words.appendChild(element("p", report.summary));
    words.appendChild(element("p", report.tls_version + " with " + report.cipher + ". Checked " + report.checked_at + ".", "mute"));
    head.appendChild(words);
    panel.appendChild(head);
    for (const item of report.issues) {
      const clock = item.clock === "today" ? "Today: " : "Tomorrow: ";
      panel.appendChild(issue(item.severity, clock + item.title, item.fix));
    }
    for (const text of report.good) panel.appendChild(issue("good", text));
    if (report.certificate) {
      panel.appendChild(element("h3", "Certificate"));
      const list = element("dl");
      const rows = [["Name", report.certificate.subject], ["Issued by", report.certificate.issuer],
        ["Key", report.certificate.key], ["Signature", report.certificate.signature],
        ["Ends", report.certificate.expires + " (" + report.certificate.days_left + " days)"]];
      for (const [name, value] of rows) {
        list.appendChild(element("dt", name));
        list.appendChild(element("dd", value));
      }
      panel.appendChild(list);
    }
    byId("site-result").replaceChildren(panel);
  }

  byId("site-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    message("site-message", "");
    byId("site-result").textContent = "";
    byId("site-button").disabled = true;
    byId("site-button").textContent = "Checking";
    try {
      showSite(await api("/api/site", { target: byId("target").value }));
    } catch (error) {
      message("site-message", error.message);
    }
    byId("site-button").disabled = false;
    byId("site-button").textContent = "Check website";
  });

  /* --- history ----------------------------------------------------------------- */

  async function loadHistory() {
    const table = byId("history-table");
    let entries = [];
    try { entries = await api("/api/history"); } catch (error) { table.textContent = error.message; return; }
    byId("history-clear").classList.toggle("hidden", !entries.length);
    if (!entries.length) {
      table.replaceChildren(element("caption", "No scans yet. Start with the demo project."));
      return;
    }
    const head = element("tr");
    for (const name of ["Grade", "Project", "When", "Today", "Tomorrow", ""]) head.appendChild(element("th", name));
    const rows = entries.map((entry) => {
      const row = element("tr");
      const grade = element("td");
      grade.appendChild(element("span", entry.grade, "grade g" + entry.grade));
      const open = element("td");
      const link = element("a", "Open report");
      link.href = "/report/" + encodeURIComponent(entry.id);
      open.appendChild(link);
      row.append(grade, element("td", entry.name), element("td", entry.when),
        element("td", entry.today), element("td", entry.tomorrow), open);
      return row;
    });
    table.replaceChildren(head, ...rows);
  }

  byId("history-clear").addEventListener("click", async () => {
    if (!confirm("Delete all saved scans?")) return;
    await api("/api/history/clear", {});
    loadHistory();
  });

  /* --- AI settings ----------------------------------------------------------------- */

  async function keyAction(path, body, waiting) {
    message("key-message", waiting, true);
    try {
      const answer = await api(path, body);
      message("key-message", answer.message, true);
    } catch (error) {
      message("key-message", error.message);
    }
    loadStatus().catch(() => {});
  }
  byId("key-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const key = byId("key").value;
    byId("key").value = "";
    keyAction("/api/key", { key }, "Saving");
  });
  byId("key-test").addEventListener("click", () => keyAction("/api/key/test", {}, "Testing. This can take a few seconds."));
  byId("key-remove").addEventListener("click", () => keyAction("/api/key/remove", {}, "Removing"));

  showTab();
  loadStatus().catch((error) => message("scan-message", error.message));
})();
