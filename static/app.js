"use strict";
const TOKEN = location.hash.slice(1);
history.replaceState(null, "", location.pathname); // le jeton ne reste pas dans l'historique
const $ = (s) => document.querySelector(s);
let hosts = [], tabs = [], active = null, seq = 0;

async function api(method, url, body) {
  const r = await fetch(url, {
    method, headers: { "X-Token": TOKEN, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && j.error === "locked") { showLock(); throw new Error("Coffre verrouillé"); }
  if (!r.ok) throw new Error(j.error || r.status);
  return j;
}

// ---------- écran de verrouillage ----------
let vaultExists = true;
async function showLock() {
  const st = await api("GET", "/api/status");
  vaultExists = st.exists;
  $("#app").hidden = true; $("#lockscreen").hidden = false;
  $("#pw").value = $("#pw2").value = ""; $("#lock-err").textContent = "";
  $("#pw2").hidden = vaultExists;
  $("#lock-btn").textContent = vaultExists ? "Déverrouiller" : "Créer le coffre";
  $("#lock-msg").textContent = vaultExists ? "Entrez votre mot de passe maître."
    : "Première utilisation : choisissez un mot de passe maître (12 caractères minimum). Il n'est pas récupérable.";
  $("#pw").focus();
}
async function submitLock() {
  const pw = $("#pw").value;
  try {
    if (!vaultExists) {
      if (pw !== $("#pw2").value) throw new Error("Les mots de passe ne correspondent pas");
      await api("POST", "/api/init", { password: pw });
    }
    await api("POST", "/api/unlock", { password: pw });
    $("#pw").value = $("#pw2").value = "";
    await enterApp();
  } catch (e) { $("#lock-err").textContent = e.message; }
}
$("#lock-btn").onclick = submitLock;
$("#pw").onkeydown = $("#pw2").onkeydown = (e) => { if (e.key === "Enter") submitLock(); };

async function enterApp() {
  $("#lockscreen").hidden = true; $("#app").hidden = false;
  await loadHosts();
}
$("#btn-lock").onclick = async () => { closeAllTabs(); await api("POST", "/api/lock"); showLock(); };
$("#btn-quit").onclick = async () => { closeAllTabs(); await api("POST", "/api/quit"); document.body.innerHTML = "<p style='padding:2em'>SSHVault arrêté. Vous pouvez fermer cet onglet.</p>"; };
$("#btn-backup").onclick = async (e) => {
  e.preventDefault();
  const r = await fetch("/api/backup", { headers: { "X-Token": TOKEN } });
  const a = document.createElement("a"); a.href = URL.createObjectURL(await r.blob());
  a.download = "sshvault-backup.enc"; a.click();
};
$("#btn-pw").onclick = async () => {
  const old = prompt("Mot de passe maître actuel :"); if (old === null) return;
  const nw = prompt("Nouveau mot de passe maître (12 caractères minimum) :"); if (!nw) return;
  if (nw !== prompt("Confirmez le nouveau mot de passe :")) return alert("Les mots de passe ne correspondent pas");
  try { await api("POST", "/api/password", { old, new: nw }); alert("Mot de passe maître modifié."); }
  catch (e) { alert(e.message); }
};

// ---------- liste des hôtes ----------
async function loadHosts() { hosts = await api("GET", "/api/hosts"); renderHosts(); }
function renderHosts() {
  const q = $("#search").value.toLowerCase(), box = $("#hostlist"); box.textContent = "";
  const groups = {};
  hosts.filter((h) => `${h.name} ${h.host} ${h.group} ${h.user}`.toLowerCase().includes(q))
    .forEach((h) => (groups[h.group || "Sans groupe"] ||= []).push(h));
  Object.keys(groups).sort().forEach((g) => {
    const t = document.createElement("div"); t.className = "grp"; t.textContent = g; box.append(t);
    groups[g].sort((a, b) => a.name.localeCompare(b.name)).forEach((h) => {
      const r = document.createElement("div"); r.className = "host";
      r.innerHTML = '<span class="n"></span><span class="s"></span><button class="e" title="Modifier">✎</button>';
      r.querySelector(".n").textContent = h.name;
      r.querySelector(".s").textContent = `${h.user}@${h.host}`;
      r.ondblclick = () => openTab(h);
      r.querySelector(".e").onclick = (e) => { e.stopPropagation(); editHost(h); };
      box.append(r);
    });
  });
}
$("#search").oninput = renderHosts;

// ---------- fiche hôte ----------
const dlg = $("#dlg"), form = $("#hostform");
let editing = null;
function syncAuth() {
  const a = form.auth.value;
  document.querySelectorAll(".a-password").forEach((e) => (e.hidden = a !== "password"));
  document.querySelectorAll(".a-key").forEach((e) => (e.hidden = a !== "key"));
}
form.auth.onchange = syncAuth;
function editHost(h) {
  editing = h || null; form.reset(); $("#dlg-err").textContent = "";
  $("#dlg-title").textContent = h ? "Modifier l'hôte" : "Nouvel hôte";
  form.jump.innerHTML = '<option value="">— aucun —</option>';
  hosts.filter((x) => !h || x.id !== h.id).forEach((x) => form.jump.add(new Option(`${x.name} (${x.host})`, x.id)));
  if (h) for (const k of ["name", "group", "host", "port", "user", "auth", "jump", "startup", "notes"]) form[k].value = h[k] ?? "";
  $("#secret-hint").textContent = h && (h.has_password || h.has_key)
    ? "Un secret est déjà enregistré : laissez vide pour le conserver." : "";
  $("#dlg-delete").hidden = $("#dlg-forget").hidden = !h;
  $("#dlg-forget").disabled = !(h && h.fingerprint);
  syncAuth(); dlg.showModal();
}
$("#add").onclick = () => editHost(null);
$("#dlg-cancel").onclick = () => dlg.close();
form.onsubmit = async (e) => {
  e.preventDefault();
  const b = Object.fromEntries(new FormData(form)); if (editing) b.id = editing.id;
  try { await api("POST", "/api/hosts", b); dlg.close(); await loadHosts(); }
  catch (er) { $("#dlg-err").textContent = er.message; }
};
$("#dlg-delete").onclick = async () => {
  if (!confirm(`Supprimer « ${editing.name} » ?`)) return;
  await api("DELETE", `/api/hosts/${editing.id}`); dlg.close(); await loadHosts();
};
$("#dlg-forget").onclick = async () => {
  await api("POST", `/api/hosts/${editing.id}/forget`); dlg.close(); await loadHosts();
};

// ---------- onglets / terminaux ----------
function openTab(h) {
  const id = ++seq;
  const pane = document.createElement("div"); pane.className = "pane"; $("#panes").append(pane);
  const tabEl = document.createElement("div"); tabEl.className = "tab";
  tabEl.innerHTML = '<span></span><button class="x" title="Fermer">✕</button>';
  tabEl.firstChild.textContent = h.name;
  $("#tabbar").append(tabEl);
  const term = new Terminal({ fontFamily: "Menlo, Consolas, 'DejaVu Sans Mono', monospace", fontSize: 14,
    cursorBlink: true, scrollback: 10000, theme: { background: "#0b0d11" } });
  const fit = new FitAddon.FitAddon(); term.loadAddon(fit);
  term.loadAddon(new WebLinksAddon.WebLinksAddon());
  const tab = { id, h, pane, tabEl, term, fit, ws: null, dead: false };
  tabs.push(tab);
  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown" || !e.ctrlKey || !e.shiftKey) return true;
    if (e.code === "KeyC") { navigator.clipboard.writeText(term.getSelection()); return false; }
    if (e.code === "KeyV") { navigator.clipboard.readText().then((t) => term.paste(t)); return false; }
    return true;
  });
  term.onData((d) => {
    if (tab.dead && d === "\r") return connect(tab);
    if (tab.ws && tab.ws.readyState === 1) tab.ws.send(JSON.stringify({ t: "i", d }));
  });
  term.onResize(({ cols, rows }) => tab.ws && tab.ws.readyState === 1 && tab.ws.send(JSON.stringify({ t: "r", c: cols, r: rows })));
  tabEl.onclick = () => activate(tab);
  tabEl.querySelector(".x").onclick = (e) => { e.stopPropagation(); closeTab(tab); };
  new ResizeObserver(() => pane.classList.contains("on") && fit.fit()).observe(pane);
  term.open(pane); activate(tab); connect(tab);
}
function connect(tab) {
  tab.dead = false; tab.term.clear();
  const { cols, rows } = tab.term;
  const ws = new WebSocket(`ws://${location.host}/ws/${tab.h.id}?t=${TOKEN}&cols=${cols}&rows=${rows}`);
  ws.binaryType = "arraybuffer"; tab.ws = ws;
  ws.onmessage = (e) => tab.term.write(typeof e.data === "string" ? e.data : new Uint8Array(e.data));
  ws.onclose = () => { tab.dead = true; tab.term.write("\r\n\x1b[90m[déconnecté — Entrée pour se reconnecter]\x1b[0m\r\n"); };
}
function activate(tab) {
  active = tab; $("#empty").hidden = true;
  tabs.forEach((t) => { t.pane.classList.toggle("on", t === tab); t.tabEl.classList.toggle("on", t === tab); });
  requestAnimationFrame(() => { tab.fit.fit(); tab.term.focus(); });
}
function closeTab(tab) {
  tab.dead = false; tab.ws && tab.ws.close(); tab.term.dispose(); tab.pane.remove(); tab.tabEl.remove();
  tabs = tabs.filter((t) => t !== tab);
  if (tabs.length) activate(tabs[tabs.length - 1]); else { active = null; $("#empty").hidden = false; }
}
function closeAllTabs() { [...tabs].forEach(closeTab); }

(async () => {
  try {
    const st = await api("GET", "/api/status");
    st.unlocked ? await enterApp() : await showLock();
  } catch (e) { document.body.textContent = "Jeton invalide : ouvrez SSHVault via l'URL affichée dans le terminal."; }
})();
