const API = "/api";
const state = { access: null, refresh: null, username: null, scenarios: [], selected: null };

/* ---------- сесія ---------- */
function loadSession() {
  try {
    state.access = localStorage.getItem("sf_access");
    state.refresh = localStorage.getItem("sf_refresh");
    state.username = localStorage.getItem("sf_username");
  } catch (e) { /* сховище недоступне */ }
}

function saveSession() {
  try {
    const entries = { sf_access: state.access, sf_refresh: state.refresh, sf_username: state.username };
    Object.entries(entries).forEach(([key, value]) => {
      if (value) localStorage.setItem(key, value); else localStorage.removeItem(key);
    });
  } catch (e) { /* ігноруємо */ }
}

function clearSession() {
  state.access = state.refresh = state.username = null;
  saveSession();
  updateAuthUI();
}

/* ---------- повідомлення ---------- */
let toastTimer;
function notify(message, kind = "info") {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.className = "toast " + kind;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4500);
}

async function rawFetch(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (state.access) headers.Authorization = "Bearer " + state.access;
  const res = await fetch(API + path, { ...options, headers });
  let data = null;
  try { data = await res.json(); } catch (e) { /* порожнє тіло */ }
  return { status: res.status, ok: res.ok, data };
}

async function refreshAccess() {
  if (!state.refresh) return false;
  try {
    const res = await fetch(API + "/auth/refresh/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh: state.refresh }),
    });
    if (!res.ok) return false;
    const data = await res.json();
    state.access = data.access;
    if (data.refresh) state.refresh = data.refresh;
    saveSession();
    return true;
  } catch (e) {
    return false;
  }
}

async function api(path, options = {}) {
  let result = await rawFetch(path, options);
  if (result.status === 401 && state.access && path !== "/auth/login/") {
    if (await refreshAccess()) {
      result = await rawFetch(path, options);
    } else {
      clearSession();
      notify("Сесія завершилась, увійдіть знову", "error");
      result = await rawFetch(path, options);
    }
  }
  return result;
}

/* ---------- інтерфейс входу ---------- */
function updateAuthUI() {
  const loggedIn = Boolean(state.access);
  document.getElementById("login-section").hidden = loggedIn;
  document.getElementById("logout-btn").hidden = !loggedIn;
  const label = document.getElementById("user-label");
  label.hidden = !loggedIn;
  label.textContent = loggedIn ? "Користувач: " + state.username : "";
  document.dispatchEvent(new CustomEvent("auth-changed"));
}

async function onLogin(event) {
  event.preventDefault();
  const username = document.getElementById("login-username").value.trim();
  const password = document.getElementById("login-password").value;
  const result = await rawFetch("/auth/login/", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  if (!result.ok) {
    notify("Невірний логін або пароль", "error");
    return;
  }
  state.access = result.data.access;
  state.refresh = result.data.refresh;
  state.username = username;
  saveSession();
  document.getElementById("login-password").value = "";
  updateAuthUI();
  notify("Вхід виконано", "success");
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function loadScenarios() {
  const result = await api("/scenarios/");
  if (!result.ok) {
    notify("Не вдалося завантажити сценарії", "error");
    return;
  }
  state.scenarios = Array.isArray(result.data) ? result.data : (result.data.results || []);
  renderScenarioList();
}

function renderScenarioList() {
  const list = document.getElementById("scenario-list");
  list.replaceChildren();
  state.scenarios.forEach((scenario) => {
    const item = el("li");
    const button = el("button", "scenario-btn");
    button.type = "button";
    button.dataset.id = scenario.id;
    button.append(el("span", "badge", scenario.vulnerability_category), scenario.name);
    button.addEventListener("click", () => selectScenario(scenario.id));
    item.append(button);
    list.append(item);
  });
}

function codeBlock(title, cls, code) {
  const box = el("div", cls);
  box.append(el("h4", "", title), el("pre", "", code));
  return box;
}

function selectScenario(id) {
  state.selected = state.scenarios.find((s) => s.id === id) || null;
  document.querySelectorAll(".scenario-btn").forEach((btn) => {
    btn.classList.toggle("active", Number(btn.dataset.id) === id);
  });
  const detail = document.getElementById("scenario-detail");
  detail.replaceChildren();
  if (!state.selected) return;

  const s = state.selected;
  const wrapper = el("div", "detail");
  wrapper.append(el("h3", "", s.name));
  wrapper.append(el("p", "hint", s.vulnerability_title));
  wrapper.append(el("p", "", "Приклад payload:"));
  wrapper.append(el("pre", "", s.payload_example));
  const codes = el("div", "codes");
  codes.append(
    codeBlock("Вразливий код", "bad", s.vulnerable_code_snippet),
    codeBlock("Безпечний код", "good", s.secure_code_snippet),
  );
  wrapper.append(codes);
  detail.append(wrapper);
  document.dispatchEvent(new CustomEvent("scenario-selected"));
}

/* ---------- старт ---------- */
document.getElementById("login-form").addEventListener("submit", onLogin);
document.getElementById("logout-btn").addEventListener("click", () => {
  clearSession();
  notify("Ви вийшли");
});
loadSession();
updateAuthUI();
loadScenarios();
