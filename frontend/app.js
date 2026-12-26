/* ==========================================================================
   git-cred frontend — zero-build static SPA (S3 / CloudFront ready)
   Preserves the existing proof-generation & inspection contracts while adding
   Google (GIS) + GitHub (PKCE) auth, role-locked portals and the admin console.
   ========================================================================== */

/* ----------------------------- Public config ----------------------------- */

// Base URL of the AWS Lambda Function URL (keep the trailing slash).
const API_BASE_URL = "https://uhnuaxa2doqfcn62b4aookph2y0sgriq.lambda-url.ap-south-1.on.aws/";
// Fill this in with your Google Cloud OAuth 2.0 Web Client ID.
const GOOGLE_CLIENT_ID = "324389491817-qki988ug2tfeii3jimibthcmk52dsl7u.apps.googleusercontent.com";
// Must exactly match an entry in ALLOWED_REDIRECT_URIS on the Lambda.
const OAUTH_REDIRECT_URI = window.location.origin + window.location.pathname;
// Optional local-development flag (no backend bypass; kept for tooling parity).
const DEV_MOCK_MODE = false;

const TOKEN_STORAGE_KEY = "gitcred_token";
const PKCE_STORAGE_KEY = "gitcred_pkce";
const LANG_COLORS = ["#6f6f72", "#a7a6a3", "#d8d9d7", "#c2b8a6", "#8fb7a0", "#c9ad7a"];
const EVENT_TYPES = [
  "SIGN_UP", "LOGIN", "LOGOUT", "PORTAL_SWITCH", "ROLE_MISMATCH_BLOCKED",
  "ADMIN_LOGIN_DENIED", "ADMIN_BOOTSTRAP", "ACCOUNT_NOT_FOUND", "ACCOUNT_CONFLICT",
  "PROOF_GENERATED", "CREDENTIAL_INSPECTED", "BOOKMARK_UPDATED", "PROVIDER_UNLINKED",
  "SESSION_REVOKED", "IDENTITY_REMOVED"
];

/* ------------------------------- App state ------------------------------- */

const state = {
  token: sessionStorage.getItem(TOKEN_STORAGE_KEY) || "",
  user: null,
  activePortal: "student",
  view: "landing",
  authRole: "student",
  authMode: "login",
  authNotice: null,
  authCompany: "",
  authRenderId: 0,
  workspaceTab: { student: "generate", recruiter: "inspect", admin: "users" },
  currentCredential: null,
  recruiterBookmarks: [],
  adminLogs: [],
  googleInitialized: false,
};

let reduceMotion = false;
let toastTimer = null;
let adminSearchTimer = null;
let routeSeq = 0;

/* -------------------------------- Helpers -------------------------------- */

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function cap(str) {
  const s = String(str || "");
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
}

function roleLabel(role) {
  if (role === "admin") return "Admin Console";
  if (role === "recruiter") return "Recruiter Portal";
  return "Student Portal";
}

function providerLabel(provider) {
  return provider === "google" ? "Google" : "GitHub";
}

function initialsFor(name) {
  const parts = String(name || "").trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "GC";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function formatDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" });
}

function formatDateTime(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString(undefined, {
    year: "numeric", month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function formatDateTimeShort(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  try {
    return new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    }).format(d);
  } catch (err) {
    try {
      return d.toLocaleString();
    } catch (err2) {
      return String(value);
    }
  }
}

function scoreVar(score) {
  if (score >= 80) return "var(--ok)";
  if (score >= 60) return "var(--warn)";
  return "var(--danger)";
}

function scoreTextClass(score) {
  if (score >= 80) return "text-ok";
  if (score >= 60) return "text-warn";
  return "text-danger";
}

function showToast(message, type = "info") {
  const el = $("toast");
  if (!el) return;
  el.textContent = message;
  el.className = "toast " + type;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4400);
}

function showLoading(on, text) {
  const overlay = $("loadingOverlay");
  if (!overlay) return;
  if (text) $("loadingText").textContent = text;
  overlay.hidden = !on;
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (err) {
    /* fall through to legacy copy */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch (err) {
    return false;
  }
}

/* --------------------------- SHA-256 / PKCE ----------------------------- */
/* crypto.subtle is unavailable on plain-HTTP S3 website origins, so a compact
   pure-JS SHA-256 fallback is included for PKCE code_challenge generation. */

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function sha256BytesAscii(text) {
  const msg = new TextEncoder().encode(text);
  const bitLen = msg.length * 8;
  const totalLen = (((msg.length + 9 + 63) >> 6) << 6);
  const buf = new Uint8Array(totalLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000));
  dv.setUint32(totalLen - 4, bitLen >>> 0);

  const H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ];
  const w = new Uint32Array(64);
  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const x0 = w[i - 15];
      const x1 = w[i - 2];
      const s0 = (rotr32(x0, 7) ^ rotr32(x0, 18) ^ (x0 >>> 3)) >>> 0;
      const s1 = (rotr32(x1, 17) ^ rotr32(x1, 19) ^ (x1 >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outDv.setUint32(i * 4, H[i]);
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomVerifier() {
  const bytes = new Uint8Array(48);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return bytesToBase64Url(bytes);
}

async function pkceChallenge(verifier) {
  try {
    if (window.crypto && window.crypto.subtle && window.TextEncoder) {
      const digest = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      return bytesToBase64Url(new Uint8Array(digest));
    }
  } catch (err) {
    /* fall through to pure JS */
  }
  return bytesToBase64Url(sha256BytesAscii(verifier));
}

/* ------------------------------ API client ------------------------------- */

class ApiFailure extends Error {
  constructor(status, data) {
    const payload = data && typeof data === "object" ? data : {};
    super(payload.error || ("Request failed (HTTP " + status + ")"));
    this.name = "ApiFailure";
    this.status = status;
    this.code = payload.code || "";
    this.data = payload;
  }
}

function buildApiUrl(path, query) {
  let url = API_BASE_URL.replace(/\/+$/, "") + path;
  if (query) {
    const params = new URLSearchParams();
    Object.keys(query).forEach((key) => {
      const val = query[key];
      if (val !== undefined && val !== null && val !== "") params.set(key, val);
    });
    const qs = params.toString();
    if (qs) url += "?" + qs;
  }
  return url;
}

async function apiFetch(path, options = {}) {
  const method = options.method || "GET";
  const headers = {};
  if (state.token) headers.Authorization = "Bearer " + state.token;
  const init = { method, headers, cache: "no-store" };
  if (options.body !== undefined && options.body !== null) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  let res;
  try {
    res = await fetch(buildApiUrl(path, options.query), init);
  } catch (err) {
    throw new ApiFailure(0, { error: "Network error. Check your connection and try again.", code: "NETWORK_ERROR" });
  }
  let data = {};
  try {
    data = await res.json();
  } catch (err) {
    data = {};
  }
  if (!res.ok) {
    const failure = new ApiFailure(res.status, data);
    if (failure.code === "SESSION_REVOKED" && state.token) {
      handleSessionRevoked(failure.data);
    }
    throw failure;
  }
  return data;
}

function apiAction(payload) {
  return apiFetch("/", { method: "POST", body: payload });
}

/* ------------------------- Session management ---------------------------- */

function applySession(token, user, activePortal) {
  state.token = token || "";
  state.user = user || null;
  if (state.token) sessionStorage.setItem(TOKEN_STORAGE_KEY, state.token);
  if (state.user) {
    const role = state.user.role;
    let portal = activePortal;
    if (role !== "admin") portal = role;
    if (!portal || ["admin", "student", "recruiter"].indexOf(portal) === -1) portal = role || "student";
    state.activePortal = portal;
    state.recruiterBookmarks = Array.isArray(state.user.bookmarks) ? state.user.bookmarks.slice() : [];
  }
  state.authNotice = null;
  state.currentCredential = null;
  state.view = "workspace";
}

function clearSession() {
  state.token = "";
  state.user = null;
  state.activePortal = "student";
  state.currentCredential = null;
  state.recruiterBookmarks = [];
  state.adminLogs = [];
  state.authNotice = null;
  sessionStorage.removeItem(TOKEN_STORAGE_KEY);
}

function handleSessionRevoked(data) {
  clearSession();
  state.authRole = "student";
  state.authMode = "login";
  state.authNotice = {
    code: "SESSION_REVOKED",
    type: "warn",
    message: (data && data.error) || "Your session was revoked or your identity was removed by an administrator.",
  };
  showLoading(false);
  renderAuthView();
  try { window.history.replaceState(null, "", "#/auth/student"); lastRouteKey = "#/auth/student"; } catch (err) { /* ignore */ }
}

async function loadMeAndResume() {
  try {
    const data = await apiFetch("/auth/me");
    applySession(state.token, data.user, data.active_portal);
    return true;
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") {
      clearSession();
    }
    return false;
  }
}

async function signOut() {
  try {
    if (state.token) await apiFetch("/auth/logout", { method: "POST", body: { all_sessions: false } });
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") {
      /* still clear local session */
    }
  }
  clearSession();
  showLanding({ replaceHash: true });
  showToast("Signed out.", "info");
}

/* ------------------- Cursor-reactive backdrop + tilt -------------------- */

function initFluidBackground() {
  reduceMotion = false;
  try {
    reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch (err) {
    reduceMotion = false;
  }
  const stage = $("stage");
  if (!stage) return;
  if (reduceMotion) {
    stage.style.setProperty("--cx", "0.5");
    stage.style.setProperty("--cy", "0.5");
    stage.style.setProperty("--lx", "0.5");
    stage.style.setProperty("--ly", "0.5");
    return;
  }
  let targetX = 0.5, targetY = 0.5;
  let curX = 0.5, curY = 0.5;
  let lagX = 0.5, lagY = 0.5;
  let lastMove = performance.now();

  window.addEventListener("pointermove", (e) => {
    targetX = Math.max(0, Math.min(1, e.clientX / Math.max(1, window.innerWidth)));
    targetY = Math.max(0, Math.min(1, e.clientY / Math.max(1, window.innerHeight)));
    lastMove = performance.now();
  }, { passive: true });

  function frame(t) {
    if (performance.now() - lastMove > 3000) {
      // Calm sinusoidal studio drift after ~3s of pointer idle.
      targetX = 0.5 + 0.2 * Math.sin(t / 5200);
      targetY = 0.5 + 0.15 * Math.cos(t / 6100);
    }
    curX += (targetX - curX) * 0.085;
    curY += (targetY - curY) * 0.085;
    lagX += (curX - lagX) * 0.045;
    lagY += (curY - lagY) * 0.045;
    stage.style.setProperty("--cx", curX.toFixed(4));
    stage.style.setProperty("--cy", curY.toFixed(4));
    stage.style.setProperty("--lx", lagX.toFixed(4));
    stage.style.setProperty("--ly", lagY.toFixed(4));
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
}

function attachTiltSurfaces(root) {
  const scope = root || document;
  const els = scope.querySelectorAll("[data-tilt], .portal-card, .auth-card, .panel");
  els.forEach((el) => {
    if (el.dataset.tiltBound === "1") return;
    el.dataset.tiltBound = "1";
    if (reduceMotion) return;
    el.addEventListener("pointermove", (e) => {
      const rect = el.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const px = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const py = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      el.style.setProperty("--mx", (px * 100).toFixed(1) + "%");
      el.style.setProperty("--my", (py * 100).toFixed(1) + "%");
      if (el.classList.contains("tilt-3d")) {
        const rx = (0.5 - py) * 7;   // clamped within ±3.5deg
        const ry = (px - 0.5) * 7;
        el.style.transform = "perspective(1200px) rotateX(" + rx.toFixed(2) + "deg) rotateY(" + ry.toFixed(2) + "deg)";
      }
    }, { passive: true });
    el.addEventListener("pointerleave", () => {
      el.style.setProperty("--mx", "50%");
      el.style.setProperty("--my", "28%");
      if (el.classList.contains("tilt-3d")) {
        el.style.transform = "perspective(1200px) rotateX(0deg) rotateY(0deg)";
      }
    });
  });
}

/* --------------------------- View switching ------------------------------ */

function setView(viewName) {
  state.view = viewName;
  const landing = $("viewLanding");
  const auth = $("viewAuth");
  const workspace = $("viewWorkspace");
  if (landing) landing.hidden = viewName !== "landing";
  if (auth) auth.hidden = viewName !== "auth";
  if (workspace) workspace.hidden = viewName !== "workspace";
}

/* ----------------------------- Hash routing ------------------------------ */

let applyingRoute = false;
let lastRouteKey = "";
let pendingSelfHash = "";

function currentRoute() {
  if (!state.user || state.view !== "workspace") {
    if (state.view === "auth") return "#/auth/" + (state.authRole || "student");
    return "#/";
  }
  if (state.currentCredential && state.currentCredential["auth-id"]) {
    return "#/proof/" + encodeURIComponent(state.currentCredential["auth-id"]);
  }
  const portal = state.activePortal;
  if (portal === "student") {
    const tab = state.workspaceTab.student || "generate";
    if (tab === "mine") return "#/student/credentials";
    if (tab === "inspect") return "#/student/inspect";
    return "#/student/generate";
  }
  if (portal === "recruiter") {
    return state.workspaceTab.recruiter === "saved" ? "#/recruiter/saved" : "#/recruiter";
  }
  const atab = state.workspaceTab.admin || "users";
  if (atab === "logs") return "#/admin/logs";
  return "#/admin";
}

function syncRoute(options) {
  const opts = options || {};
  if (applyingRoute) return;
  const route = currentRoute();
  if (route === lastRouteKey) return;
  lastRouteKey = route;
  try {
    if (opts.replace) {
      window.history.replaceState(null, "", route);
    } else if (window.location.hash !== route) {
      pendingSelfHash = route;
      window.location.hash = route;
    }
  } catch (err) {
    /* ignore history failures */
  }
}

function parseRoute(hash) {
  const raw = String(hash || "").replace(/^#/, "");
  if (!raw || raw === "/") return { name: "landing" };
  if (raw.indexOf("id=") === 0) {
    let legacyId = "";
    try { legacyId = decodeURIComponent(raw.slice(3)).trim(); } catch (err) { legacyId = raw.slice(3).trim(); }
    return legacyId ? { name: "proof", id: legacyId } : null;
  }
  const parts = raw.split("/").filter(Boolean).map((p) => {
    try { return decodeURIComponent(p); } catch (err) { return p; }
  });
  if (!parts.length) return { name: "landing" };
  const head = parts[0].toLowerCase();
  if (head === "auth" && parts[1]) {
    const role = parts[1].toLowerCase();
    if (["student", "recruiter", "admin"].indexOf(role) !== -1) return { name: "auth", role };
    return null;
  }
  if (head === "student") {
    const tab = (parts[1] || "generate").toLowerCase();
    if (tab === "generate" || tab === "credentials") return { name: "student", tab: tab === "credentials" ? "mine" : "generate" };
    if (tab === "inspect") return { name: "student", tab: "inspect" };
    if (tab === "mine") return { name: "student", tab: "mine" };
    return null;
  }
  if (head === "recruiter") {
    const tab = (parts[1] || "inspect").toLowerCase();
    if (tab === "saved") return { name: "recruiter", tab: "saved" };
    if (tab === "inspect" || tab === "") return { name: "recruiter", tab: "inspect" };
    return null;
  }
  if (head === "admin") {
    const tab = (parts[1] || "users").toLowerCase();
    if (tab === "logs") return { name: "admin", tab: "logs" };
    if (tab === "users" || tab === "") return { name: "admin", tab: "users" };
    return null;
  }
  if (head === "proof" && parts[1]) return { name: "proof", id: parts[1] };
  if (head === "id" && parts[1]) return { name: "proof", id: parts[1] };
  return null;
}

function fallbackRouteForUser() {
  if (!state.user) return { name: "landing" };
  if (state.user.role === "student") return { name: "student", tab: "generate" };
  if (state.user.role === "recruiter") return { name: "recruiter", tab: "inspect" };
  const portal = state.activePortal || "admin";
  if (portal === "student") return { name: "student", tab: "generate" };
  if (portal === "recruiter") return { name: "recruiter", tab: "inspect" };
  return { name: "admin", tab: "users" };
}

function workspaceNeedsRender() {
  const ws = $("viewWorkspace");
  return !ws || ws.hidden || state.view !== "workspace" || !ws.firstElementChild;
}

async function applyRoute(route) {
  const seq = ++routeSeq;
  applyingRoute = true;
  try {
    if (!route) route = fallbackRouteForUser();

    if (route.name === "landing") {
      state.currentCredential = null;
      showLanding({ skipRoute: true });
      return;
    }

    if (route.name === "auth") {
      state.currentCredential = null;
      if (state.user && state.token) {
        // Already authenticated — send the user to their workspace.
        showWorkspace({ skipRoute: true });
        if (state.activePortal !== "admin") {
          // Keep the hash aligned with the non-admin portal.
          return applyRoute(fallbackRouteForUser());
        }
      } else {
        openAuth(route.role, "login", "", null, { skipRoute: true });
      }
      return;
    }

    // Protected workspace routes
    if (!state.user || !state.token) {
      const role = route.name === "recruiter" ? "recruiter" : (route.name === "admin" ? "admin" : "student");
      openAuth(role, "login", "", null, { skipRoute: true });
      return;
    }

    if (route.name === "proof") {
      if (workspaceNeedsRender()) showWorkspace({ skipRoute: true });
      if (state.activePortal === "admin") {
        const ok = await switchPortal("student", { silent: true, skipRoute: true });
        if (!ok || seq !== routeSeq) return;
      }
      if (state.activePortal === "student") {
        state.workspaceTab.student = "inspect";
        renderStudentTab("inspect", { skipRoute: true });
      } else if (state.activePortal === "recruiter") {
        state.workspaceTab.recruiter = "inspect";
        renderRecruiterTab("inspect", { skipRoute: true });
      }
      const inspectInput = $("inspectInput");
      if (inspectInput) inspectInput.value = route.id;
      const cred = await inspectCredential(route.id, { skipRoute: true });
      if (cred && seq === routeSeq) {
        const inspectInput2 = $("inspectInput");
        if (inspectInput2) inspectInput2.value = route.id;
      }
      return;
    }

    const role = state.user.role;
    if (route.name === "student" && role !== "student" && role !== "admin") {
      return applyRoute(fallbackRouteForUser());
    }
    if (route.name === "recruiter" && role !== "recruiter" && role !== "admin") {
      return applyRoute(fallbackRouteForUser());
    }
    if (route.name === "admin" && role !== "admin") {
      return applyRoute(fallbackRouteForUser());
    }

    if (route.name === "student" && state.activePortal !== "student") {
      const ok = await switchPortal("student", { silent: true, skipRoute: true });
      if (!ok || seq !== routeSeq) return;
    } else if (route.name === "recruiter" && state.activePortal !== "recruiter") {
      const ok = await switchPortal("recruiter", { silent: true, skipRoute: true });
      if (!ok || seq !== routeSeq) return;
    } else if (route.name === "admin" && state.activePortal !== "admin") {
      const ok = await switchPortal("admin", { silent: true, skipRoute: true });
      if (!ok || seq !== routeSeq) return;
    }

    state.currentCredential = null;
    if (route.name === "student") state.workspaceTab.student = route.tab;
    else if (route.name === "recruiter") state.workspaceTab.recruiter = route.tab;
    else if (route.name === "admin") state.workspaceTab.admin = route.tab;
    if (workspaceNeedsRender()) {
      showWorkspace({ skipRoute: true });
    } else {
      renderWorkspace({ skipRoute: true });
    }
  } finally {
    applyingRoute = false;
  }
}

async function handleHashChange() {
  const hash = window.location.hash || "#/";
  const normalized = hash === "#" ? "#/" : hash;
  // Ignore the hashchange fired by our own syncRoute() update.
  if ((pendingSelfHash && normalized === pendingSelfHash) || normalized === lastRouteKey) {
    pendingSelfHash = "";
    return;
  }
  pendingSelfHash = "";
  lastRouteKey = normalized;
  let route = parseRoute(hash);
  let unknown = !route;
  if (!route && normalized.indexOf("#id=") === 0) {
    let legacyId = "";
    try { legacyId = decodeURIComponent(normalized.slice(4)).trim(); } catch (err) { legacyId = normalized.slice(4).trim(); }
    if (legacyId) {
      route = { name: "proof", id: legacyId };
      unknown = false;
    }
  }
  await applyRoute(route);
  // If another navigation started while this one awaited, don't clobber it.
  const nowHash = window.location.hash || "#/";
  const nowNormalized = nowHash === "#" ? "#/" : nowHash;
  if (nowNormalized !== normalized) return;
  const canonical = currentRoute();
  if ((unknown || canonical !== normalized) && canonical && window.location.hash !== canonical) {
    try {
      window.history.replaceState(null, "", canonical);
      lastRouteKey = canonical;
    } catch (err) {
      /* ignore */
    }
  }
}

function renderHeader() {
  const loggedIn = !!state.user;
  const adminBtn = $("adminSignInBtn");
  const cluster = $("userCluster");
  if (adminBtn) adminBtn.hidden = loggedIn;
  if (cluster) cluster.hidden = !loggedIn;
  if (!loggedIn) return;

  const u = state.user;
  const nameEl = $("userName");
  if (nameEl) nameEl.textContent = u.display_name || u.email || "Account";
  const roleChip = $("userRoleChip");
  if (roleChip) {
    roleChip.textContent = u.role || "";
    roleChip.className = "role-chip role-" + (u.role || "");
  }
  const avatar = $("userAvatar");
  const initials = $("userInitials");
  if (u.avatar_url && avatar && initials) {
    avatar.src = u.avatar_url;
    avatar.alt = u.display_name || "Avatar";
    avatar.hidden = false;
    initials.hidden = true;
  } else if (avatar && initials) {
    avatar.hidden = true;
    initials.hidden = false;
    initials.textContent = initialsFor(u.display_name || u.email);
  }
  const switcher = $("portalSwitcher");
  if (switcher) {
    const isAdmin = u.role === "admin";
    switcher.hidden = !isAdmin;
    if (isAdmin) {
      switcher.querySelectorAll("[data-switch-portal]").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.switchPortal === state.activePortal);
      });
    }
  }
}

function showLanding(options = {}) {
  const opts = options || {};
  document.body.classList.remove("in-workspace");
  setView("landing");
  renderHeader();
  attachTiltSurfaces($("viewLanding"));
  if (!opts.skipRoute) syncRoute({ replace: !!opts.replaceHash });
}

function openAuth(role, mode, message, type, options = {}) {
  const opts = options || {};
  state.authRole = role;
  state.authMode = (role === "admin") ? "login" : (mode || "login");
  state.authNotice = message ? { message, code: "", type: type || "error" } : null;
  renderAuthView(opts);
}

function showAuthNotice(code, message, type) {
  state.authNotice = { code: code || "", message: message || "", type: type || "error" };
  renderAuthNotice();
}

/* ------------------------------ Auth view -------------------------------- */

function renderAuthNotice() {
  const banner = $("authBanner");
  if (!banner) return;
  const notice = state.authNotice;
  if (!notice || !notice.message) {
    banner.hidden = true;
    banner.innerHTML = "";
    return;
  }
  let actions = "";
  if (notice.code === "ROLE_MISMATCH" && notice.registered_role) {
    actions = '<button type="button" class="banner-btn" data-auth-action="switch-role-login" data-role="' +
      escapeHtml(notice.registered_role) + '">Switch to ' + escapeHtml(cap(notice.registered_role)) + ' Login</button>';
  } else if (notice.code === "ACCOUNT_NOT_FOUND") {
    actions = '<button type="button" class="banner-btn" data-auth-action="switch-signup">Create ' +
      escapeHtml(cap(state.authRole)) + ' account</button>';
  }
  const tone = notice.type || (notice.code === "SESSION_REVOKED" ? "warn" : "error");
  banner.className = "banner " + tone;
  banner.innerHTML = '<span>' + escapeHtml(notice.message) + '</span>' +
    (actions ? '<div class="banner-actions">' + actions + '</div>' : "");
  banner.hidden = false;
}

function ensureGoogleLibrary() {
  if (window.google && window.google.accounts && window.google.accounts.id) return Promise.resolve();
  return new Promise((resolve) => {
    let tries = 0;
    const timer = setInterval(() => {
      tries += 1;
      if (window.google && window.google.accounts && window.google.accounts.id) {
        clearInterval(timer);
        resolve();
      } else if (tries > 40) {
        clearInterval(timer);
        resolve();
      }
    }, 200);
  });
}

function setupGoogleButton() {
  const wrap = $("googleBtn");
  if (!wrap) return;
  wrap.innerHTML = "";
  const renderId = state.authRenderId;
  if (!GOOGLE_CLIENT_ID || GOOGLE_CLIENT_ID.indexOf("REPLACE_") === 0) {
    wrap.innerHTML = '<div class="provider-unavailable">Set GOOGLE_CLIENT_ID in frontend/app.js to enable Google Sign-In</div>';
    return;
  }
  ensureGoogleLibrary().then(() => {
    if (renderId !== state.authRenderId) return;
    if (!(window.google && window.google.accounts && window.google.accounts.id)) {
      wrap.innerHTML = '<div class="provider-unavailable">Google Sign-In is unavailable right now</div>';
      return;
    }
    try {
      window.google.accounts.id.initialize({
        client_id: GOOGLE_CLIENT_ID,
        callback: handleGoogleCredential,
        ux_mode: "popup",
        auto_select: false,
      });
      const width = Math.min(360, Math.max(240, wrap.clientWidth || 320));
      window.google.accounts.id.renderButton(wrap, {
        theme: "outline",
        size: "large",
        shape: "pill",
        text: state.authMode === "signup" ? "signup_with" : "sign_in_with",
        logo_alignment: "center",
        width: width,
      });
    } catch (err) {
      wrap.innerHTML = '<div class="provider-unavailable">Google Sign-In could not be initialized</div>';
    }
  });
}

function renderAuthView(options = {}) {
  const opts = options || {};
  const role = state.authRole || "student";
  const mode = role === "admin" ? "login" : (state.authMode || "login");
  state.authMode = mode;
  state.authRenderId += 1;
  document.body.classList.remove("in-workspace");
  setView("auth");
  renderHeader();

  const card = $("authCard");
  if (card) card.classList.toggle("admin-mode", role === "admin");
  const badge = $("authRoleBadge");
  if (badge) badge.textContent = roleLabel(role);

  const tabs = $("authTabs");
  if (tabs) {
    if (role === "admin") {
      tabs.innerHTML = '<button type="button" class="auth-tab active" role="tab" aria-selected="true">Sign In</button>';
    } else {
      tabs.innerHTML =
        '<button type="button" class="auth-tab' + (mode === "login" ? " active" : "") + '" role="tab" aria-selected="' +
        (mode === "login") + '" data-auth-mode="login">Sign In</button>' +
        '<button type="button" class="auth-tab' + (mode === "signup" ? " active" : "") + '" role="tab" aria-selected="' +
        (mode === "signup") + '" data-auth-mode="signup">Sign Up</button>';
    }
  }

  const caption = $("authCaption");
  if (caption) {
    if (role === "admin") {
      caption.textContent = "Restricted to allowlisted administrator accounts. Sign in with an approved Google or GitHub identity.";
    } else if (role === "recruiter") {
      caption.textContent = mode === "signup"
        ? "Create a recruiter profile to inspect credentials, audit commit attribution and save shortlists."
        : "Sign in to the Recruiter Portal to inspect saved Credential IDs and verify diff fingerprints.";
    } else {
      caption.textContent = mode === "signup"
        ? "Create a student profile to mint tamper-evident Proof of Skill credentials from public GitHub pull requests."
        : "Sign in to the Student Portal to generate and manage your GC- Proof of Skill credentials.";
    }
  }

  const companyWrap = $("recruiterCompanyWrap");
  if (companyWrap) {
    const showCompany = role === "recruiter" && mode === "signup";
    companyWrap.hidden = !showCompany;
    if (showCompany) {
      const companyInput = $("companyInput");
      if (companyInput) companyInput.value = state.authCompany || "";
    }
  }

  const githubBtn = $("githubBtn");
  if (githubBtn) {
    githubBtn.disabled = false;
    const label = githubBtn.querySelector("span");
    if (label) label.textContent = "Continue with GitHub";
  }
  const providers = $("authProviders");
  if (providers) providers.classList.remove("is-busy");

  renderAuthNotice();
  setupGoogleButton();
  if (!opts.skipRoute) syncRoute();
}

function setAuthBusy(isBusy) {
  const providers = $("authProviders");
  if (providers) providers.classList.toggle("is-busy", isBusy);
  const githubBtn = $("githubBtn");
  if (githubBtn) githubBtn.disabled = isBusy;
}

function handleAuthFailure(err, role, mode) {
  setAuthBusy(false);
  const code = err.code || "";
  if (code === "SESSION_REVOKED") return; // already rendered by apiFetch
  if (["ROLE_MISMATCH", "ACCOUNT_NOT_FOUND", "ADMIN_UNAUTHORIZED"].indexOf(code) !== -1) {
    state.authRole = err.data && err.data.attempted_role ? err.data.attempted_role : (role || state.authRole);
    state.authMode = code === "ROLE_MISMATCH" ? "login" : (mode || "login");
    state.authNotice = {
      code: code,
      type: code === "ROLE_MISMATCH" ? "warn" : "error",
      message: err.message,
      registered_role: err.data ? err.data.registered_role : "",
    };
    if (state.view === "auth") {
      renderAuthView();
    } else {
      renderAuthView();
    }
  } else {
    showAuthNotice(code, err.message, "error");
  }
}

function currentCompanyValue() {
  if (state.authRole !== "recruiter" || state.authMode !== "signup") return "";
  const input = $("companyInput");
  return input ? input.value.trim() : (state.authCompany || "");
}

async function enterAfterLogin(preferredHash) {
  let hash = window.location.hash || "";
  if ((!hash || hash === "#/" || hash === "#") && preferredHash) hash = preferredHash;
  const intended = parseRoute(hash);
  if (intended && intended.name !== "landing" && intended.name !== "auth") {
    await applyRoute(intended);
    const canonical = currentRoute();
    if (canonical && window.location.hash !== canonical) {
      try { window.history.replaceState(null, "", canonical); lastRouteKey = canonical; } catch (err) { /* ignore */ }
    }
  } else {
    showWorkspace();
  }
}

async function exchangeGoogleCredential(credential) {
  const role = state.authRole;
  const mode = state.authMode;
  const company = currentCompanyValue();
  setAuthBusy(true);
  try {
    const data = await apiFetch("/auth/google", {
      method: "POST",
      body: { credential, role_intent: role, mode, company },
    });
    applySession(data.token, data.user, data.active_portal);
    await enterAfterLogin();
  } catch (err) {
    handleAuthFailure(err, role, mode);
  }
}

function handleGoogleCredential(response) {
  if (!response || !response.credential) {
    showAuthNotice("MISSING_GOOGLE_CREDENTIAL", "Google sign-in was cancelled or returned no credential.", "error");
    return;
  }
  exchangeGoogleCredential(response.credential);
}

async function startGitHubAuth() {
  const role = state.authRole;
  const mode = state.authMode;
  const company = currentCompanyValue();
  setAuthBusy(true);
  try {
    const verifier = randomVerifier();
    const challenge = await pkceChallenge(verifier);
    sessionStorage.setItem(PKCE_STORAGE_KEY, JSON.stringify({ verifier, role, mode, returnHash: window.location.hash || "" }));
    const data = await apiFetch("/auth/github/start", {
      method: "POST",
      body: {
        role_intent: role,
        mode,
        redirect_uri: OAUTH_REDIRECT_URI,
        code_challenge: challenge,
        company,
      },
    });
    if (!data.authorize_url) throw new ApiFailure(500, { error: "GitHub authorization URL was not returned." });
    window.location.href = data.authorize_url;
  } catch (err) {
    handleAuthFailure(err, role, mode);
  }
}

function cleanOAuthQuery() {
  const cleanUrl = window.location.origin + window.location.pathname + (window.location.hash || "");
  try {
    window.history.replaceState({}, document.title, cleanUrl);
  } catch (err) {
    /* ignore */
  }
}

async function finishGitHubCallback(code, oauthState) {
  let verifier = "";
  let savedRole = "student";
  let returnHash = "";
  try {
    const raw = sessionStorage.getItem(PKCE_STORAGE_KEY);
    if (raw) {
      const saved = JSON.parse(raw);
      verifier = saved.verifier || "";
      savedRole = saved.role || "student";
      returnHash = saved.returnHash || "";
    }
  } catch (err) {
    /* ignore malformed */
  }
  sessionStorage.removeItem(PKCE_STORAGE_KEY);
  showLoading(true, "Verifying GitHub identity…");
  try {
    const data = await apiFetch("/auth/github/callback", {
      method: "POST",
      body: { code, state: oauthState, code_verifier: verifier },
    });
    showLoading(false);
    applySession(data.token, data.user, data.active_portal);
    await enterAfterLogin(returnHash);
  } catch (err) {
    showLoading(false);
    if (["ROLE_MISMATCH", "ACCOUNT_NOT_FOUND", "ADMIN_UNAUTHORIZED"].indexOf(err.code) !== -1) {
      state.authRole = (err.data && err.data.attempted_role) || savedRole;
      state.authMode = "login";
      handleAuthFailure(err, state.authRole, "login");
    } else if (err.code !== "SESSION_REVOKED") {
      state.authRole = savedRole;
      state.authMode = "login";
      showAuthNotice(err.code, err.message, "error");
      renderAuthView();
    }
  }
}

/* ----------------------------- Workspaces -------------------------------- */

function showWorkspace(options = {}) {
  const opts = options || {};
  if (!state.user) {
    showLanding();
    return;
  }
  document.body.classList.add("in-workspace");
  setView("workspace");
  renderHeader();
  renderWorkspace(opts);
}

function renderWorkspace(options = {}) {
  const opts = options || {};
  if (!state.user) return;
  const role = state.user.role;
  let portal = state.activePortal;
  if (role === "student") portal = "student";
  else if (role === "recruiter") portal = "recruiter";
  else if (["admin", "student", "recruiter"].indexOf(portal) === -1) portal = "admin";
  state.activePortal = portal;
  if (portal === "student") renderStudentWorkspace();
  else if (portal === "recruiter") renderRecruiterWorkspace();
  else renderAdminWorkspace();
  renderHeader();
  if (!opts.skipRoute) syncRoute();
}

async function switchPortal(portal, options = {}) {
  const opts = options || {};
  try {
    const data = await apiFetch("/auth/switch-portal", { method: "POST", body: { portal } });
    applySession(data.token, data.user, data.active_portal);
    renderHeader();
    renderWorkspace({ skipRoute: !!opts.skipRoute });
    if (!opts.silent) showToast("Switched to " + cap(portal) + " portal.", "ok");
    return true;
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
    return false;
  }
}

/* ---------------------------- Student portal ----------------------------- */

function renderStudentWorkspace() {
  const user = state.user;
  const credCount = (user.credential_ids || []).length;
  const root = $("viewWorkspace");
  root.innerHTML =
    '<div class="workspace role-student">' +
      '<div class="ws-head">' +
        '<div>' +
          '<div class="eyebrow">STUDENT PORTAL</div>' +
          '<h2 class="ws-title">Proof of Skill Studio</h2>' +
          '<p class="ws-sub">Generate noise-filtered, cryptographically sealed GC- credentials from public GitHub pull requests.</p>' +
        '</div>' +
        '<div class="ws-meta">' +
          '<span class="chip">' + escapeHtml(user.email || "") + '</span>' +
          '<span class="chip">' + escapeHtml(credCount) + ' credential' + (credCount === 1 ? '' : 's') + '</span>' +
        '</div>' +
      '</div>' +
      '<div class="ws-tabs" role="tablist" aria-label="Student portal sections">' +
        '<button type="button" role="tab" class="ws-tab" data-student-tab="generate">Generate Proof</button>' +
        '<button type="button" role="tab" class="ws-tab" data-student-tab="mine">My Credentials</button>' +
        '<button type="button" role="tab" class="ws-tab" data-student-tab="inspect">Inspect Credential</button>' +
      '</div>' +
      '<div id="studentPanel"></div>' +
      '<div id="credentialPanel" class="credential-panel" hidden></div>' +
    '</div>';

  root.querySelectorAll("[data-student-tab]").forEach((btn) => {
    btn.addEventListener("click", () => renderStudentTab(btn.dataset.studentTab));
  });
  renderStudentTab(state.workspaceTab.student || "generate");
}

function hideCredentialPanel() {
  const panel = $("credentialPanel");
  if (panel) {
    panel.hidden = true;
    panel.innerHTML = "";
  }
  state.currentCredential = null;
}

function renderStudentTab(tab, options = {}) {
  const opts = options || {};
  state.workspaceTab.student = tab;
  const root = $("viewWorkspace");
  root.querySelectorAll("[data-student-tab]").forEach((btn) => {
    const active = btn.dataset.studentTab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  hideCredentialPanel();
  const panel = $("studentPanel");
  if (!panel) return;

  if (tab === "mine") {
    panel.innerHTML =
      '<div class="panel">' +
        '<div class="section-title">My Credentials</div>' +
        '<p class="section-sub">Every GC- credential minted by this student account.</p>' +
        '<div id="myCredsList" class="list-wrap"><div class="empty-state">Loading your credentials…</div></div>' +
      '</div>';
    loadStudentCredentials();
    if (!opts.skipRoute) syncRoute();
    return;
  }

  if (tab === "inspect") {
    panel.innerHTML =
      '<div class="panel">' +
        '<div class="section-title">Inspect Credential</div>' +
        '<p class="section-sub">Read-only lookup of any saved GC- credential ID.</p>' +
        '<div class="input-row">' +
          '<input type="text" id="inspectInput" placeholder="GC-XXXXXXXX" autocomplete="off" spellcheck="false" />' +
          '<button type="button" class="pill-btn" id="inspectBtn">Load Credential</button>' +
        '</div>' +
      '</div>';
    const btn = $("inspectBtn");
    const input = $("inspectInput");
    if (btn) btn.addEventListener("click", () => inspectCredential(input ? input.value.trim() : ""));
    if (input) input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") inspectCredential(input.value.trim());
    });
    if (!opts.skipRoute) syncRoute();
    return;
  }

  panel.innerHTML =
    '<div class="panel">' +
      '<div class="section-title">Generate Proof from PR</div>' +
      '<p class="section-sub">Paste a public GitHub Pull Request URL. Commit ownership, security checks, rubric scores and interviewer verification prompts are sealed with a SHA-256 diff fingerprint.</p>' +
      '<div class="input-row">' +
        '<input type="text" id="prInput" placeholder="https://github.com/owner/repo/pull/123" autocomplete="off" spellcheck="false" />' +
        '<button type="button" class="pill-btn" id="analyzeBtn">Analyze &amp; Issue Proof</button>' +
      '</div>' +
      '<div class="sample-bar">' +
        '<span>Quick Demo PRs:</span>' +
        '<button type="button" class="sample-chip" data-sample-pr="https://github.com/aws/aws-cdk/pull/36538">aws/aws-cdk#36538</button>' +
        '<button type="button" class="sample-chip" data-sample-pr="https://github.com/fastapi/fastapi/pull/12961">fastapi/fastapi#12961</button>' +
        '<button type="button" class="sample-chip" data-sample-pr="https://github.com/octocat/Hello-World/pull/1">octocat/Hello-World#1</button>' +
      '</div>' +
    '</div>';

  const analyzeBtn = $("analyzeBtn");
  if (analyzeBtn) analyzeBtn.addEventListener("click", analyzePR);
  const prInput = $("prInput");
  if (prInput) prInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") analyzePR();
  });
  panel.querySelectorAll("[data-sample-pr]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const input = $("prInput");
      if (input) {
        input.value = chip.dataset.samplePr;
        input.focus();
      }
    });
  });
  if (!opts.skipRoute) syncRoute();
}

async function analyzePR() {
  const input = $("prInput");
  const prUrl = input ? input.value.trim() : "";
  if (!prUrl) {
    showToast("Enter a public GitHub Pull Request URL first.", "error");
    return;
  }
  const btn = $("analyzeBtn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Auditing Commits & Diffs...";
  }
  try {
    const data = await apiAction({ action: "analyze", pr_url: prUrl });
    if (state.user) {
      const ids = Array.isArray(state.user.credential_ids) ? state.user.credential_ids.slice() : [];
      if (ids.indexOf(data.credential["auth-id"]) === -1) ids.push(data.credential["auth-id"]);
      state.user.credential_ids = ids;
    }
    showCredentialPanel(data.credential);
    showToast("Credential " + data.credential["auth-id"] + " generated and sealed in DynamoDB.", "ok");  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Analyze & Issue Proof";
    }
  }
}

async function loadStudentCredentials() {
  const list = $("myCredsList");
  if (!list) return;
  try {
    const data = await apiFetch("/student/credentials");
    if (state.user) state.user.credential_ids = data.credential_ids || [];
    const creds = data.credentials || [];
    if (!creds.length) {
      list.innerHTML = '<div class="empty-state">No credentials minted yet. Generate a proof from a public GitHub PR to get started.</div>';
      return;
    }
    list.innerHTML = creds.map((cred) => {
      const analysis = cred.analysis || {};
      const id = cred["auth-id"];
      return (
        '<div class="list-card">' +
          '<div class="list-main">' +
            '<div class="list-title"><span class="pill id">' + escapeHtml(id) + '</span><span>' + escapeHtml(cred.pr_title || "Untitled Pull Request") + '</span></div>' +
            '<div class="list-sub">' + escapeHtml(cred.repo || "") + (cred.pr_number ? ' #' + escapeHtml(cred.pr_number) : '') +
              ' · Score ' + escapeHtml(analysis.overall_score != null ? analysis.overall_score : "—") +
              ' · Sealed ' + escapeHtml(formatDate(cred.created_at)) + '</div>' +
          '</div>' +
          '<div class="list-actions">' +
            '<button type="button" class="btn-secondary" data-inspect-id="' + escapeHtml(id) + '">Inspect</button>' +
            '<button type="button" class="btn-secondary" data-copy-id="' + escapeHtml(id) + '">Copy ID</button>' +
          '</div>' +
        '</div>'
      );
    }).join("");
    list.onclick = (e) => {
      const inspectBtn = e.target.closest("[data-inspect-id]");
      if (inspectBtn) {
        const id = inspectBtn.dataset.inspectId;
        state.workspaceTab.student = "inspect";
        renderStudentTab("inspect", { skipRoute: true });
        const input = $("inspectInput");
        if (input) input.value = id;
        inspectCredential(id);
        return;
      }
      const copyBtn = e.target.closest("[data-copy-id]");
      if (copyBtn) {
        copyText(copyBtn.dataset.copyId).then((ok) => {
          showToast(ok ? "Copied " + copyBtn.dataset.copyId + " to clipboard." : "Could not copy credential ID.", ok ? "ok" : "error");
        });
      }
    };
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") {
      list.innerHTML = '<div class="empty-state">' + escapeHtml(err.message) + '</div>';
    }
  }
}

/* --------------------------- Recruiter portal ---------------------------- */

function renderRecruiterWorkspace() {
  const user = state.user;
  const savedCount = (user.bookmarks || []).length;
  const root = $("viewWorkspace");
  root.innerHTML =
    '<div class="workspace role-recruiter">' +
      '<div class="ws-head">' +
        '<div>' +
          '<div class="eyebrow">RECRUITER PORTAL</div>' +
          '<h2 class="ws-title">Credential Audit Room</h2>' +
          '<p class="ws-sub">Inspect saved Credential IDs, verify multi-contributor commit attribution, and audit SHA-256 diff fingerprints.</p>' +
        '</div>' +
        '<div class="ws-meta">' +
          '<span class="chip">' + escapeHtml(user.email || "") + '</span>' +
          '<span class="chip">' + escapeHtml(savedCount) + ' shortlisted</span>' +
        '</div>' +
      '</div>' +
      '<div class="ws-tabs" role="tablist" aria-label="Recruiter portal sections">' +
        '<button type="button" role="tab" class="ws-tab" data-recruiter-tab="inspect">Inspect Saved Credential ID</button>' +
        '<button type="button" role="tab" class="ws-tab" data-recruiter-tab="saved">Saved / Shortlisted</button>' +
      '</div>' +
      '<div id="recruiterPanel"></div>' +
      '<div id="credentialPanel" class="credential-panel" hidden></div>' +
    '</div>';

  root.querySelectorAll("[data-recruiter-tab]").forEach((btn) => {
    btn.addEventListener("click", () => renderRecruiterTab(btn.dataset.recruiterTab));
  });
  renderRecruiterTab(state.workspaceTab.recruiter || "inspect");
}

function renderRecruiterTab(tab, options = {}) {
  const opts = options || {};
  state.workspaceTab.recruiter = tab;
  const root = $("viewWorkspace");
  root.querySelectorAll("[data-recruiter-tab]").forEach((btn) => {
    const active = btn.dataset.recruiterTab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  hideCredentialPanel();
  const panel = $("recruiterPanel");
  if (!panel) return;

  if (tab === "saved") {
    panel.innerHTML =
      '<div class="panel">' +
        '<div class="section-title">Saved / Shortlisted</div>' +
        '<p class="section-sub">Bookmarked GC- credentials persisted to your recruiter profile in DynamoDB.</p>' +
        '<div id="savedList" class="list-wrap"><div class="empty-state">Loading shortlist…</div></div>' +
      '</div>';
    loadRecruiterBookmarks();
    if (!opts.skipRoute) syncRoute();
    return;
  }

  panel.innerHTML =
    '<div class="panel">' +
      '<div class="section-title">Inspect Saved Credential ID</div>' +
      '<p class="section-sub">Enter a GC- credential ID to audit commit attribution, SHA-256 fingerprints, security checks and mentor sign-offs.</p>' +
      '<div class="input-row">' +
        '<input type="text" id="inspectInput" placeholder="GC-XXXXXXXX" autocomplete="off" spellcheck="false" />' +
        '<button type="button" class="pill-btn" id="inspectBtn">Load Credential</button>' +
      '</div>' +
    '</div>';
  const btn = $("inspectBtn");
  const input = $("inspectInput");
  if (btn) btn.addEventListener("click", () => inspectCredential(input ? input.value.trim() : ""));
  if (input) input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") inspectCredential(input.value.trim());
  });
  if (!opts.skipRoute) syncRoute();
}

async function loadRecruiterBookmarks() {
  const list = $("savedList");
  if (!list) return;
  try {
    const data = await apiFetch("/recruiter/bookmarks");
    state.recruiterBookmarks = data.bookmarks || [];
    if (state.user) state.user.bookmarks = state.recruiterBookmarks;
    renderSavedBookmarks();
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") {
      list.innerHTML = '<div class="empty-state">' + escapeHtml(err.message) + '</div>';
    }
  }
}

function renderSavedBookmarks() {
  const list = $("savedList");
  if (!list) return;
  const bookmarks = state.recruiterBookmarks || [];
  if (!bookmarks.length) {
    list.innerHTML = '<div class="empty-state">No saved credentials yet. Inspect a GC- credential and click “Save Bookmark” to shortlist it.</div>';
    return;
  }
  list.innerHTML = bookmarks.map((b) => {
    const id = b.auth_id || b.credential_id || b.id || "";
    const notes = b.notes || "";
    return (
      '<div class="list-card">' +
        '<div class="list-main">' +
          '<div class="list-title"><span class="pill id">' + escapeHtml(id) + '</span></div>' +
          '<div class="list-sub">Shortlisted ' + escapeHtml(formatDate(b.added_at)) +
            (b.updated_at && b.updated_at !== b.added_at ? ' · Updated ' + escapeHtml(formatDate(b.updated_at)) : '') + '</div>' +
          '<div class="input-row compact" style="margin-top: 0.55rem;">' +
            '<input type="text" data-bookmark-note="' + escapeHtml(id) + '" value="' + escapeHtml(notes) + '" placeholder="Shortlist note..." />' +
          '</div>' +
        '</div>' +
        '<div class="list-actions">' +
          '<button type="button" class="btn-secondary" data-save-bookmark="' + escapeHtml(id) + '">Save Note</button>' +
          '<button type="button" class="btn-secondary" data-inspect-bookmark="' + escapeHtml(id) + '">Inspect</button>' +
          '<button type="button" class="btn-secondary" data-remove-bookmark="' + escapeHtml(id) + '">Remove</button>' +
        '</div>' +
      '</div>'
    );
  }).join("");

  list.onclick = (e) => {
    const inspectBtn = e.target.closest("[data-inspect-bookmark]");
    if (inspectBtn) {
      inspectCredential(inspectBtn.dataset.inspectBookmark);
      return;
    }
    const removeBtn = e.target.closest("[data-remove-bookmark]");
    if (removeBtn) {
      deleteBookmark(removeBtn.dataset.removeBookmark);
      return;
    }
    const saveBtn = e.target.closest("[data-save-bookmark]");
    if (saveBtn) {
      const id = saveBtn.dataset.saveBookmark;
      const input = list.querySelector('[data-bookmark-note="' + (window.CSS && CSS.escape ? CSS.escape(id) : id) + '"]');
      saveBookmark(id, input ? input.value.trim() : "");
    }
  };
}

async function saveBookmark(authId, notes) {
  try {
    const data = await apiFetch("/recruiter/bookmarks", {
      method: "POST",
      body: { auth_id: authId, notes: notes || "" },
    });
    state.recruiterBookmarks = data.bookmarks || [];
    if (state.user) state.user.bookmarks = state.recruiterBookmarks;
    showToast("Bookmark saved for " + authId + ".", "ok");
    if ($("savedList")) renderSavedBookmarks();
    if (state.currentCredential && state.currentCredential["auth-id"] === authId) {
      showCredentialPanel(state.currentCredential, { scroll: false });
    }
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  }
}

async function deleteBookmark(authId) {
  try {
    const data = await apiFetch("/recruiter/bookmarks", {
      method: "DELETE",
      body: { auth_id: authId },
    });
    state.recruiterBookmarks = data.bookmarks || [];
    if (state.user) state.user.bookmarks = state.recruiterBookmarks;
    showToast("Removed " + authId + " from shortlist.", "info");
    if ($("savedList")) renderSavedBookmarks();
    if (state.currentCredential && state.currentCredential["auth-id"] === authId) {
      showCredentialPanel(state.currentCredential, { scroll: false });
    }
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  }
}

async function inspectCredential(id, options = {}) {
  const opts = options || {};
  if (!id) {
    showToast("Enter a credential ID such as GC-1A2B3C4D.", "error");
    return null;
  }
  try {
    const data = await apiFetch("/", { query: { id } });
    showCredentialPanel(data.credential, { skipRoute: !!opts.skipRoute });
    return data.credential;
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
    return null;
  }
}

/* --------------------- Credential inspection rendering ------------------- */

function showCredentialPanel(cred, options = {}) {
  const opts = options || {};
  const panel = $("credentialPanel");
  if (!panel) return;
  state.currentCredential = cred;
  panel.hidden = false;

  let bookmarkBar = "";
  if (state.activePortal === "recruiter") {
    const id = cred["auth-id"];
    const existing = (state.recruiterBookmarks || []).filter((b) => b && b.auth_id === id)[0];
    const noteVal = existing ? (existing.notes || "") : "";
    bookmarkBar =
      '<div class="credential-action-bar no-print">' +
        '<span class="eyebrow">SAVED / SHORTLISTED</span>' +
        '<div class="input-row compact">' +
          '<input type="text" id="bookmarkNote" placeholder="Optional shortlist note..." value="' + escapeHtml(noteVal) + '" />' +
          '<button type="button" class="pill-btn" data-cred-action="bookmark-save">Save Bookmark</button>' +
          (existing ? '<button type="button" class="btn-secondary" data-cred-action="bookmark-remove">Remove</button>' : '') +
        '</div>' +
      '</div>';
  }

  panel.innerHTML = bookmarkBar + buildCredentialHTML(cred);
  panel.onclick = handleCredentialClick;
  const sel = panel.querySelector("#diffFileSelect");
  if (sel) sel.onchange = renderSelectedDiff;
  renderSelectedDiff();
  attachTiltSurfaces(panel);
  if (opts.scroll !== false) {
    try {
      panel.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
    } catch (err) {
      /* ignore */
    }
  }
  if (!opts.skipRoute) syncRoute();
}

function buildCredentialHTML(cred) {
  const analysis = cred.analysis || {};
  const overall = Number(analysis.overall_score != null ? analysis.overall_score : 0);
  const fm = cred.file_metrics || {};
  const rev = cred.peer_reviews || {};
  const ci = cred.ci_checks || {};
  const sec = cred.security_scan || {};
  const hygiene = cred.commit_hygiene || {};

  const metrics = [
    { label: "Repository", val: cred.repo || "-", sub: "PR #" + (cred.pr_number || "-") + " by @" + (cred.pr_author || "-") },
    { label: "Effective Code Δ", val: (fm.effective_lines_changed != null ? fm.effective_lines_changed : ((cred.additions || 0) + (cred.deletions || 0))) + " lines", sub: "+" + (cred.additions || 0) + " / -" + (cred.deletions || 0) + " raw (" + (fm.noise_lines_excluded || 0) + " noise excluded)" },
    { label: "Files Audited", val: (cred.changed_files || 0) + " files", sub: ((fm.category_counts || {}).production || 0) + " prod • " + ((fm.category_counts || {}).test || 0) + " test • " + ((fm.category_counts || {}).config_infra || 0) + " infra" },
    { label: "Test Coverage Share", val: (fm.test_ratio_pct != null ? fm.test_ratio_pct : 0) + "%", sub: "CI Checks: " + (ci.status || "n/a") + " (" + (ci.passed || 0) + "/" + (ci.total_checks || 0) + ")" },
    { label: "Peer Reviews", val: (rev.approvals || 0) + " Approved", sub: (rev.total_reviews || 0) + " review event(s)" },
    { label: "Static Security", val: (sec.findings || []).length + " Flag(s)", sub: (sec.error_handling_files || []).length + " file(s) with error handling" },
  ];

  const metricsHtml = metrics.map((m) =>
    '<div class="metric-box">' +
      '<div class="metric-label">' + escapeHtml(m.label) + '</div>' +
      '<div class="metric-val">' + escapeHtml(m.val) + '</div>' +
      '<div class="metric-sub">' + escapeHtml(m.sub) + '</div>' +
    '</div>'
  ).join("");

  const langs = fm.languages || [];
  const langBarHtml = langs.map((l, idx) =>
    '<div style="width: ' + Math.max(2, Number(l.pct) || 0) + '%; background: ' + LANG_COLORS[idx % LANG_COLORS.length] + ';" title="' +
    escapeHtml(l.language) + ': ' + escapeHtml(l.pct) + '%"></div>'
  ).join("");
  const langLegendHtml = langs.length
    ? langs.map((l, idx) =>
        '<span><span class="lang-dot" style="background: ' + LANG_COLORS[idx % LANG_COLORS.length] + ';"></span>' +
        escapeHtml(l.language) + ' <strong>' + escapeHtml(l.pct) + '%</strong> (' + escapeHtml(l.lines) + 'L)</span>'
      ).join("")
    : '<span>No source code lines detected outside excluded files.</span>';

  const rubric = analysis.rubric || {};
  const rubricMeta = [
    ["architecture", "Architecture & Scope"],
    ["code_quality", "Code Quality & Hygiene"],
    ["testing", "Testing & Verification"],
    ["security", "Security & Edge Cases"],
  ];
  const rubricHtml = rubricMeta.map(([key, label]) => {
    const item = rubric[key] || { score: 0, rationale: "Not evaluated." };
    const score = Number(item.score) || 0;
    return (
      '<div class="rubric-card">' +
        '<div class="rubric-head"><span>' + escapeHtml(label) + '</span><span class="' + scoreTextClass(score) + '">' + escapeHtml(score) + '/100</span></div>' +
        '<div class="progress-track"><div class="progress-fill" style="width: ' + Math.min(100, score) + '%; background: ' + scoreVar(score) + ';"></div></div>' +
        '<div class="rubric-text">' + escapeHtml(item.rationale) + '</div>' +
      '</div>'
    );
  }).join("");

  const skills = analysis.verified_skills || [];
  const skillsHtml = skills.map((s) => {
    const obj = typeof s === "string" ? { skill: s, level: "Proficient", files: [], evidence: "" } : s;
    const levelClass = obj.level === "Advanced" ? "pill accent" : (obj.level === "Proficient" ? "pill ok" : "pill");
    return (
      '<div class="skill-card">' +
        '<div class="skill-top">' +
          '<span class="skill-name">' + escapeHtml(obj.skill) + '</span>' +
          '<span class="' + levelClass + '">' + escapeHtml(obj.level || "Proficient") + '</span>' +
        '</div>' +
        '<div class="skill-ev">' + escapeHtml(obj.evidence) + '</div>' +
        '<div class="file-tags">' + (obj.files || []).map((f) => '<span class="file-tag">' + escapeHtml(f) + '</span>').join("") + '</div>' +
      '</div>'
    );
  }).join("");

  const contributors = cred.contributors || [];
  const contribHtml = contributors.map((c) =>
    '<tr>' +
      '<td><strong>@' + escapeHtml(c.username) + '</strong>' +
        (Number(c.verified_commits) > 0 ? '<div class="list-sub text-ok">✓ ' + escapeHtml(c.verified_commits) + ' signed</div>' : '') +
      '</td>' +
      '<td>' + escapeHtml(c.commits) + '</td>' +
      '<td><span class="text-ok">+' + escapeHtml(c.additions) + '</span> <span class="text-danger">-' + escapeHtml(c.deletions) + '</span></td>' +
      '<td>' + escapeHtml(c.test_lines || 0) + 'L</td>' +
      '<td><strong>' + escapeHtml(c.share_pct) + '%</strong>' +
        '<div class="bar-bg"><div class="bar-fill" style="width: ' + Math.min(100, Number(c.share_pct) || 0) + '%;"></div></div>' +
      '</td>' +
      '<td><div class="file-tags">' + (c.files || []).map((f) => '<span class="file-tag">' + escapeHtml(f) + '</span>').join("") + '</div></td>' +
    '</tr>'
  ).join("");

  const evList = analysis.reviewable_evidence || [];
  const evHtml = evList.map((ev) => {
    const obj = typeof ev === "string" ? { file: "PR Diff", observation: ev, impact: "" } : ev;
    return (
      '<div class="ev-item">' +
        '<div class="ev-file">' + escapeHtml(obj.file) + '</div>' +
        '<div class="ev-obs">' + escapeHtml(obj.observation) + '</div>' +
        (obj.impact ? '<div class="ev-imp">Signal: ' + escapeHtml(obj.impact) + '</div>' : '') +
      '</div>'
    );
  }).join("");

  const secNotes = analysis.security_notes || [];
  const staticFindings = sec.findings || [];
  const secHtml = secNotes.map((n) =>
    '<div class="ev-item tone-ok"><div class="ev-obs">' + escapeHtml(n) + '</div></div>'
  ).join("") + staticFindings.map((f) =>
    '<div class="ev-item ' + (f.severity === "HIGH" ? "tone-danger" : "tone-warn") + '">' +
      '<div class="ev-file">[' + escapeHtml(f.severity) + '] ' + escapeHtml(f.file) + ' : line ~' + escapeHtml(f.line) + '</div>' +
      '<div class="ev-obs">' + escapeHtml(f.rule) + '</div>' +
      '<div class="ev-imp mono">' + escapeHtml(f.snippet) + '</div>' +
    '</div>'
  ).join("");

  const questions = analysis.verification_questions || [];
  const questionsHtml = questions.map((q, i) =>
    '<div class="q-item">' +
      '<div class="q-text">Q' + (i + 1) + '. ' + escapeHtml(q.question) + '</div>' +
      '<div class="q-signal"><strong>Strong Author Signal:</strong> ' + escapeHtml(q.expected_signal) + '</div>' +
    '</div>'
  ).join("");

  const signoffs = (cred.mentor_signoffs && cred.mentor_signoffs.length)
    ? cred.mentor_signoffs
    : ((cred.mentor_signoff && cred.mentor_signoff.verified) ? [cred.mentor_signoff] : []);
  const showSignoffSection = !state.user || (state.user.role !== "student" && state.activePortal !== "student");
  const signoffHtml = signoffs.length
    ? signoffs.map((s) =>
        '<div class="ev-item tone-ok">' +
          '<div class="ev-obs"><strong>' + escapeHtml(s.mentor_name) + '</strong> (' + escapeHtml(s.mentor_role) + ') — ' +
            '<span class="text-ok">Approved</span></div>' +
          (s.notes ? '<div class="ev-imp">Note: "' + escapeHtml(s.notes) + '"</div>' : '') +
          '<div class="ev-imp mono">Signed: ' + escapeHtml(formatDateTimeShort(s.signed_at)) +
            (s.attestation_hash ? ' • Seal: ' + escapeHtml(s.attestation_hash) : '') + '</div>' +
        '</div>'
      ).join("")
    : '<div class="empty-state">No mentor or faculty sign-offs recorded yet.</div>';

  let mentorBadge;
  if (signoffs.length) {
    const latest = signoffs[signoffs.length - 1];
    mentorBadge = '<span class="pill ok" id="mentorBadge">✓ Verified by ' + escapeHtml(latest.mentor_name) + '</span>';
  } else {
    mentorBadge = '<span class="pill warn" id="mentorBadge">Awaiting Mentor Sign-Off</span>';
  }

  const stateBadge = cred.merged
    ? '<span class="pill accent" id="prStateBadge">MERGED</span>'
    : '<span class="pill ' + (cred.pr_state === "open" ? "ok" : "") + '" id="prStateBadge">' + escapeHtml(String(cred.pr_state || "unknown").toUpperCase()) + '</span>';

  const diffs = cred.file_diffs || [];
  const diffOptions = diffs.map((d, i) =>
    '<option value="' + i + '">' + escapeHtml(d.filename) + ' (+' + escapeHtml(d.additions) + '/-' + escapeHtml(d.deletions) + ') [' + escapeHtml(d.category) + ']</option>'
  ).join("");

  return (
    '<div class="cred-stack">' +
      '<div class="panel">' +
        '<div class="hero-top">' +
          '<div style="flex: 1; min-width: 260px;">' +
            '<div class="pill-row">' +
              '<span class="pill id" id="credId">' + escapeHtml(cred["auth-id"] || "GC-00000000") + '</span>' +
              stateBadge +
              mentorBadge +
              '<span class="pill accent" id="tamperBadge">SHA-256 Sealed</span>' +
            '</div>' +
            '<h2 id="prTitle">' + escapeHtml(cred.pr_title || "Untitled Pull Request") + '</h2>' +
            '<div class="pr-meta">' +
              '<a id="prLink" href="' + escapeHtml(cred.pr_url || "#") + '" target="_blank" rel="noopener noreferrer">View PR on GitHub ↗</a>' +
              '<span class="pill-sep" id="branchInfo">' +
                (cred.base_branch ? escapeHtml(cred.head_branch) + ' → ' + escapeHtml(cred.base_branch) + ' (' + escapeHtml(String(cred.head_sha || "").slice(0, 7)) + ')' : '') +
              '</span>' +
            '</div>' +
          '</div>' +
          '<div class="action-bar no-print">' +
            '<button type="button" class="pill-btn" data-cred-action="verify">Re-Verify vs GitHub</button>' +
            '<button type="button" class="btn-secondary" data-cred-action="copy-link">Copy Share Link</button>' +
            '<button type="button" class="btn-secondary" data-cred-action="export-json">Export JSON</button>' +
            '<button type="button" class="btn-secondary" data-cred-action="print">Print Report</button>' +
          '</div>' +
        '</div>' +
        '<div class="score-ring-wrap">' +
          '<div class="score-badge" id="scoreRing" style="--score-color: ' + scoreVar(overall) + ';">' +
            '<span class="score-num" id="overallScore">' + escapeHtml(overall) + '</span>' +
            '<span class="score-den">/ 100</span>' +
          '</div>' +
          '<div class="score-copy">' +
            '<div class="score-kicker">Engineering Audit Summary</div>' +
            '<p id="aiSummary">' + escapeHtml(analysis.summary || "") + '</p>' +
            '<div id="engineTag">Audit Engine: ' + escapeHtml(analysis.engine || "git-cred") + ' • Issued: ' + escapeHtml(formatDateTimeShort(cred.created_at)) + '</div>' +
          '</div>' +
        '</div>' +
        '<div class="metrics-grid">' + metricsHtml + '</div>' +
        '<div class="lang-wrap">' +
          '<div class="metric-label">Effective Language Breakdown (Lockfiles &amp; Generated Files Excluded)</div>' +
          '<div class="lang-bar">' + langBarHtml + '</div>' +
          '<div class="lang-legend">' + langLegendHtml + '</div>' +
        '</div>' +
        '<div class="hash-box">' +
          '<div><strong>SHA-256 Diff Fingerprint:</strong> ' + escapeHtml(cred.diff_sha256 || "-") + '</div>' +
          '<div><strong>Credential Record Seal:</strong> ' + escapeHtml(cred.record_seal || "-") + '</div>' +
        '</div>' +
      '</div>' +

      '<div class="panel">' +
        '<div class="section-title">Engineering Evidence Rubric</div>' +
        '<p class="section-sub">Transparent breakdown across architecture, code quality, testing rigor, and security hygiene.</p>' +
        '<div class="rubric-grid">' + rubricHtml + '</div>' +
      '</div>' +

      '<div class="panel">' +
        '<div class="section-title">Verified Technical Skills (File-Anchored)</div>' +
        '<p class="section-sub">Every claimed skill is tied to specific files and code observations from this Pull Request.</p>' +
        '<div class="skills-grid">' + skillsHtml + '</div>' +
      '</div>' +

      '<div class="panel">' +
        '<div class="section-title">' +
          '<span>Commit-Level Contributor Attribution</span>' +
          '<span class="list-sub">' + escapeHtml(hygiene.non_merge_commits || 0) + ' non-merge commits • ' +
            escapeHtml(hygiene.verified_commits || 0) + ' GPG verified • ' + escapeHtml(hygiene.conventional_pct || 0) + '% conventional</span>' +
        '</div>' +
        '<p class="section-sub">Ownership share is computed from non-merge commits excluding lockfiles and build artifacts so individual contribution stays accurate.</p>' +
        '<div class="table-wrap">' +
          '<table>' +
            '<thead><tr>' +
              '<th>Contributor</th><th>Commits</th><th>Effective Code Δ</th><th>Test Lines</th><th>Effective Share</th><th>Primary Files Owned</th>' +
            '</tr></thead>' +
            '<tbody id="contribTable">' + contribHtml + '</tbody>' +
          '</table>' +
        '</div>' +
      '</div>' +

      '<div class="panel">' +
        '<div class="section-title">Reviewable Engineering Evidence &amp; Static Security Audit</div>' +
        '<p class="section-sub">Specific, verifiable code observations paired with automated line-level security scanning.</p>' +
        '<div id="evidenceContainer">' + evHtml + '</div>' +
        '<div style="margin-top: 1rem;">' +
          '<div class="section-title" style="font-size: 0.8rem;">Security &amp; Hygiene Observations</div>' +
          '<div id="securityContainer">' + (secHtml || '<div class="list-sub">No security issues reported.</div>') + '</div>' +
        '</div>' +
      '</div>' +

      '<div class="panel">' +
        '<div class="section-title">Interviewer Authorship Verification Prompts</div>' +
        '<p class="section-sub">Targeted technical questions derived directly from this PR diff so a recruiter or mentor can confirm genuine authorship in 2 minutes.</p>' +
        '<div id="questionsContainer">' + questionsHtml + '</div>' +
      '</div>' +

      (showSignoffSection
        ? '<div class="panel">' +
            '<div class="section-title">Mentor / Faculty Cryptographic Sign-Off</div>' +
            '<p class="section-sub">Each sign-off binds the verifier\'s name, role, and timestamp to this PR\'s SHA-256 diff fingerprint.</p>' +
            '<div id="signoffList" style="margin-bottom: 0.9rem;">' + signoffHtml + '</div>' +
            '<div class="input-row no-print">' +
              '<input type="text" id="mentorName" placeholder="Verifier Name (e.g., Prof. A. Sharma)" />' +
              '<input type="text" id="mentorRole" placeholder="Role (e.g., Faculty Advisor / Tech Lead)" />' +
              '<input type="text" id="mentorNotes" placeholder="Optional verification note (e.g., Reviewed live demo)" />' +
              '<button type="button" class="pill-btn" id="signoffBtn" data-cred-action="signoff">Sign Off Proof</button>' +
            '</div>' +
          '</div>'
        : '') +

      '<div class="panel">' +
        '<div class="section-title">' +
          '<span>Interactive Diff Audit Inspector</span>' +
          (diffs.length ? '<select id="diffFileSelect" class="no-print" aria-label="Select file diff" style="max-width: 420px; flex: 0 1 380px;">' + diffOptions + '</select>' : '') +
        '</div>' +
        '<p class="section-sub" id="diffMetaSub">Inspect the exact code lines behind every skill and rubric score above.</p>' +
        '<div class="diff-viewer" id="diffViewer"></div>' +
      '</div>' +
    '</div>'
  );
}

/* ------------------------------- Handlers -------------------------------- */

function handleCredentialClick(e) {
  const btn = e.target.closest("[data-cred-action]");
  if (!btn) return;
  const action = btn.dataset.credAction;
  if (action === "verify") verifyLiveIntegrity();
  else if (action === "copy-link") copyShareLink();
  else if (action === "export-json") downloadJsonBundle();
  else if (action === "print") window.print();
  else if (action === "signoff") submitSignoff();
  else if (action === "bookmark-save") {
    const noteInput = $("bookmarkNote");
    saveBookmark(state.currentCredential["auth-id"], noteInput ? noteInput.value.trim() : "");
  } else if (action === "bookmark-remove") {
    deleteBookmark(state.currentCredential["auth-id"]);
  }
}

async function verifyLiveIntegrity() {
  if (!state.currentCredential) return;
  const credId = state.currentCredential["auth-id"];
  const btn = document.querySelector('#credentialPanel [data-cred-action="verify"]');
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Checking Live GitHub...";
  }
  try {
    const data = await apiAction({ action: "verify", auth_id: credId });
    const v = data.verification;
    const badge = $("tamperBadge");
    if (badge) {
      if (v.intact) {
        badge.className = "pill ok";
        badge.textContent = "✓ Live Diff Match Verified";
      } else {
        badge.className = "pill danger";
        badge.textContent = "⚠ PR Modified Since Issuance";
      }
    }
    if (v.intact) {
      showToast("Cryptographic match confirmed (" + v.checked_at + "): live GitHub diff SHA-256 matches the sealed DynamoDB fingerprint.", "ok");
    } else {
      showToast("Diff hash mismatch: the PR on GitHub has been updated since issuance (live: " + String(v.live_sha256 || "").slice(0, 16) + "…).", "error");
    }
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Re-Verify vs GitHub";
    }
  }
}

async function submitSignoff() {
  if (!state.currentCredential) return;
  const nameInput = $("mentorName");
  const roleInput = $("mentorRole");
  const notesInput = $("mentorNotes");
  const mentorName = nameInput ? nameInput.value.trim() : "";
  const mentorRole = (roleInput && roleInput.value.trim()) || "Technical Mentor";
  const notes = notesInput ? notesInput.value.trim() : "";
  if (!mentorName) {
    showToast("Enter the verifier's name before signing off.", "error");
    return;
  }
  const btn = $("signoffBtn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Signing...";
  }
  try {
    const data = await apiAction({
      action: "signoff",
      auth_id: state.currentCredential["auth-id"],
      mentor_name: mentorName,
      mentor_role: mentorRole,
      notes,
    });
    state.currentCredential = data.credential;
    showCredentialPanel(data.credential, { scroll: false });
    showToast("Mentor sign-off recorded by " + mentorName + ".", "ok");
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Sign Off Proof";
    }
  }
}

function renderSelectedDiff() {
  const cred = state.currentCredential;
  const viewer = $("diffViewer");
  const metaSub = $("diffMetaSub");
  if (!viewer || !cred) return;
  const diffs = cred.file_diffs || [];
  if (!diffs.length) {
    if (metaSub) metaSub.textContent = "No text patch preview available (binary or excluded files only).";
    viewer.innerHTML = '<div class="diff-line diff-ctx">No diff lines stored for this PR.</div>';
    return;
  }
  const select = $("diffFileSelect");
  const idx = select ? (Number(select.value) || 0) : 0;
  const fileObj = diffs[idx] || diffs[0];
  if (!fileObj) return;
  if (metaSub) {
    metaSub.textContent =
      fileObj.filename + " • " + fileObj.language + " • " + String(fileObj.status || "").toUpperCase() +
      " (+" + fileObj.additions + " / -" + fileObj.deletions + ")" +
      (fileObj.truncated ? " • Truncated preview" : "");
  }
  const lines = String(fileObj.patch || "").split("\n");
  viewer.innerHTML = lines.map((line) => {
    let cls = "diff-ctx";
    if (line.indexOf("@@") === 0) cls = "diff-hunk";
    else if (line.indexOf("+") === 0) cls = "diff-add";
    else if (line.indexOf("-") === 0) cls = "diff-del";
    return '<div class="diff-line ' + cls + '">' + escapeHtml(line) + '</div>';
  }).join("");
}

async function copyShareLink() {
  if (!state.currentCredential) return;
  const url = window.location.origin + window.location.pathname + "#/proof/" + encodeURIComponent(state.currentCredential["auth-id"]);
  const ok = await copyText(url);
  showToast(ok ? "Shareable Proof URL copied: " + url : "Could not copy share link.", ok ? "ok" : "error");
}

function downloadJsonBundle() {
  if (!state.currentCredential) return;
  const blob = new Blob([JSON.stringify(state.currentCredential, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = state.currentCredential["auth-id"] + "-proof.json";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(a.href);
}

/* ----------------------------- Admin console ----------------------------- */

function renderAdminWorkspace() {
  const user = state.user;
  const root = $("viewWorkspace");
  root.innerHTML =
    '<div class="workspace role-admin">' +
      '<div class="ws-head">' +
        '<div>' +
          '<div class="eyebrow">ADMIN CONSOLE</div>' +
          '<h2 class="ws-title">Identity &amp; Audit Control</h2>' +
          '<p class="ws-sub">Monitor who is logging in, inspect role-lock activity, revoke sessions, and manage linked identities.</p>' +
        '</div>' +
        '<div class="ws-meta">' +
          '<span class="chip">' + escapeHtml(user.email || "") + '</span>' +
          '<span class="chip">Administrator</span>' +
        '</div>' +
      '</div>' +
      '<div class="kpi-strip" id="adminKpis">' +
        '<div class="kpi-card"><div class="kpi-label">Total Users</div><div class="kpi-value">—</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Role Split</div><div class="kpi-value">—</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Logins (Last 24h)</div><div class="kpi-value">—</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Blocked Attempts (24h)</div><div class="kpi-value">—</div></div>' +
      '</div>' +
      '<div class="quick-portal-bar">' +
        '<span>Quick portal access</span>' +
        '<button type="button" class="pill-btn" data-admin-portal="student">Student Page</button>' +
        '<button type="button" class="pill-btn" data-admin-portal="recruiter">Recruiter Page</button>' +
      '</div>' +
      '<div class="ws-tabs" role="tablist" aria-label="Admin console sections">' +
        '<button type="button" role="tab" class="ws-tab" data-admin-tab="users">Users &amp; Identities</button>' +
        '<button type="button" role="tab" class="ws-tab" data-admin-tab="logs">Activity Logs</button>' +
      '</div>' +
      '<div id="adminPanel"></div>' +
    '</div>';

  root.querySelectorAll("[data-admin-portal]").forEach((btn) => {
    btn.addEventListener("click", () => switchPortal(btn.dataset.adminPortal));
  });
  root.querySelectorAll("[data-admin-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.workspaceTab.admin = btn.dataset.adminTab;
      renderAdminTab(btn.dataset.adminTab);
    });
  });
  renderAdminTab(state.workspaceTab.admin || "users");
  loadAdminOverview();
}

async function loadAdminOverview() {
  try {
    const data = await apiFetch("/admin/overview");
    const strip = $("adminKpis");
    if (!strip) return;
    const o = data.overview || {};
    const split = o.role_split || {};
    const cards = [
      { label: "Total Users", value: o.total_users != null ? o.total_users : 0, sub: "All registered identities" },
      { label: "Role Split", value: (split.student || 0) + " / " + (split.recruiter || 0) + " / " + (split.admin || 0), sub: "Students / Recruiters / Admins" },
      { label: "Logins (Last 24h)", value: o.logins_24h != null ? o.logins_24h : 0, sub: "Successful sign-ins" },
      { label: "Blocked Attempts (24h)", value: o.blocked_24h != null ? o.blocked_24h : 0, sub: "Role mismatches & admin denials" },
    ];
    strip.innerHTML = cards.map((c) =>
      '<div class="kpi-card">' +
        '<div class="kpi-label">' + escapeHtml(c.label) + '</div>' +
        '<div class="kpi-value">' + escapeHtml(c.value) + '</div>' +
        '<div class="kpi-sub">' + escapeHtml(c.sub) + '</div>' +
      '</div>'
    ).join("");
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  }
}

function renderAdminTab(tab, options = {}) {
  const opts = options || {};
  state.workspaceTab.admin = tab;
  const root = $("viewWorkspace");
  root.querySelectorAll("[data-admin-tab]").forEach((btn) => {
    const active = btn.dataset.adminTab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  const panel = $("adminPanel");
  if (!panel) return;

  if (tab === "logs") {
    const ef = state.adminLogFilters || {};
    const eventOptions = ['<option value="ALL">All Events</option>'].concat(
      EVENT_TYPES.map((ev) => '<option value="' + ev + '"' + (ef.event_type === ev ? ' selected' : '') + '>' + ev + '</option>')
    ).join("");
    panel.innerHTML =
      '<div class="panel">' +
        '<div class="section-title">Activity Logs</div>' +
        '<p class="section-sub">Chronological audit trail of sign-ups, logins, role-lock blocks, credential actions and admin changes (latest 200 events).</p>' +
        '<div class="filter-bar">' +
          '<input type="text" id="adminLogSearch" placeholder="Search email, user, target or details..." value="' + escapeHtml(ef.q || "") + '" />' +
          '<select id="adminLogEvent" aria-label="Filter by event type">' + eventOptions + '</select>' +
          '<select id="adminLogStatus" aria-label="Filter by status">' +
            '<option value="all"' + (ef.status === "all" || !ef.status ? " selected" : "") + '>All Statuses</option>' +
            '<option value="success"' + (ef.status === "success" ? " selected" : "") + '>Success</option>' +
            '<option value="blocked"' + (ef.status === "blocked" ? " selected" : "") + '>Blocked</option>' +
            '<option value="error"' + (ef.status === "error" ? " selected" : "") + '>Error</option>' +
          '</select>' +
          '<select id="adminLogRole" aria-label="Filter by role">' +
            '<option value="all"' + (ef.role === "all" || !ef.role ? " selected" : "") + '>All Roles</option>' +
            '<option value="student"' + (ef.role === "student" ? " selected" : "") + '>Student</option>' +
            '<option value="recruiter"' + (ef.role === "recruiter" ? " selected" : "") + '>Recruiter</option>' +
            '<option value="admin"' + (ef.role === "admin" ? " selected" : "") + '>Admin</option>' +
          '</select>' +
          '<button type="button" class="btn-secondary" id="adminRefreshLogs">Refresh</button>' +
          '<button type="button" class="btn-secondary" id="adminExportLogs">Export JSON</button>' +
        '</div>' +
        '<div class="admin-table-wrap">' +
          '<table class="admin-table">' +
            '<thead><tr>' +
              '<th>Timestamp</th><th>Actor</th><th>Portal</th><th>Action</th><th>Status</th><th>Source IP / User-Agent</th><th>Target / Details</th>' +
            '</tr></thead>' +
            '<tbody id="adminLogsBody"><tr><td colspan="7">Loading activity logs…</td></tr></tbody>' +
          '</table>' +
        '</div>' +
      '</div>';

    const refreshBtn = $("adminRefreshLogs");
    if (refreshBtn) refreshBtn.addEventListener("click", () => {
      syncAdminLogFilters();
      loadAdminLogs();
    });
    const exportBtn = $("adminExportLogs");
    if (exportBtn) exportBtn.addEventListener("click", exportAdminLogs);
    ["adminLogEvent", "adminLogStatus", "adminLogRole"].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener("change", () => {
        syncAdminLogFilters();
        loadAdminLogs();
      });
    });
    const search = $("adminLogSearch");
    if (search) search.addEventListener("input", () => {
      clearTimeout(adminSearchTimer);
      adminSearchTimer = setTimeout(() => {
        syncAdminLogFilters();
        loadAdminLogs();
      }, 350);
    });
    loadAdminLogs();
    if (!opts.skipRoute) syncRoute();
    return;
  }

  const uf = state.adminUserFilters || {};
  panel.innerHTML =
    '<div class="panel">' +
      '<div class="section-title">Users &amp; Identities</div>' +
      '<p class="section-sub">Who is logging in, which providers are linked, and controls to revoke sessions, unlink providers or remove identities.</p>' +
      '<div class="filter-bar">' +
        '<input type="text" id="adminUserSearch" placeholder="Search name, email, GitHub username..." value="' + escapeHtml(uf.q || "") + '" />' +
        '<select id="adminRoleFilter" aria-label="Filter users by role">' +
          '<option value="all"' + (uf.role === "all" || !uf.role ? " selected" : "") + '>All Roles</option>' +
          '<option value="student"' + (uf.role === "student" ? " selected" : "") + '>Student</option>' +
          '<option value="recruiter"' + (uf.role === "recruiter" ? " selected" : "") + '>Recruiter</option>' +
          '<option value="admin"' + (uf.role === "admin" ? " selected" : "") + '>Admin</option>' +
        '</select>' +
        '<button type="button" class="btn-secondary" id="adminRefreshUsers">Refresh</button>' +
      '</div>' +
      '<div class="admin-table-wrap">' +
        '<table class="admin-table">' +
          '<thead><tr>' +
            '<th>User</th><th>Role</th><th>Linked Providers</th><th>Last Login</th><th>Total Logins</th><th>Credentials / Saved</th><th>Actions</th>' +
          '</tr></thead>' +
          '<tbody id="adminUsersBody"><tr><td colspan="7">Loading users…</td></tr></tbody>' +
        '</table>' +
      '</div>' +
    '</div>';

  const refreshBtn = $("adminRefreshUsers");
  if (refreshBtn) refreshBtn.addEventListener("click", () => {
    syncAdminUserFilters();
    loadAdminUsers();
  });
  const roleFilter = $("adminRoleFilter");
  if (roleFilter) roleFilter.addEventListener("change", () => {
    syncAdminUserFilters();
    loadAdminUsers();
  });
  const search = $("adminUserSearch");
  if (search) search.addEventListener("input", () => {
    clearTimeout(adminSearchTimer);
    adminSearchTimer = setTimeout(() => {
      syncAdminUserFilters();
      loadAdminUsers();
    }, 350);
  });
  loadAdminUsers();
  if (!opts.skipRoute) syncRoute();
}

function syncAdminUserFilters() {
  state.adminUserFilters = {
    role: $("adminRoleFilter") ? $("adminRoleFilter").value : "all",
    q: $("adminUserSearch") ? $("adminUserSearch").value.trim() : "",
  };
}

function syncAdminLogFilters() {
  state.adminLogFilters = {
    event_type: $("adminLogEvent") ? $("adminLogEvent").value : "ALL",
    status: $("adminLogStatus") ? $("adminLogStatus").value : "all",
    role: $("adminLogRole") ? $("adminLogRole").value : "all",
    q: $("adminLogSearch") ? $("adminLogSearch").value.trim() : "",
  };
}

async function loadAdminUsers() {
  const body = $("adminUsersBody");
  if (!body) return;
  const filters = state.adminUserFilters || { role: "all", q: "" };
  try {
    const data = await apiFetch("/admin/users", {
      query: {
        role: filters.role && filters.role !== "all" ? filters.role : "",
        q: filters.q || "",
      },
    });
    state.adminUsers = data.users || [];
    renderAdminUsers();
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") {
      body.innerHTML = '<tr><td colspan="7">' + escapeHtml(err.message) + '</td></tr>';
    }
  }
}

function renderAdminUsers() {
  const body = $("adminUsersBody");
  if (!body) return;
  const users = state.adminUsers || [];
  if (!users.length) {
    body.innerHTML = '<tr><td colspan="7">No users match the current filters.</td></tr>';
    return;
  }
  const selfId = state.user ? state.user.user_id : "";
  body.innerHTML = users.map((u) => {
    const providers = Array.isArray(u.providers) ? u.providers : [];
    const providerChips = providers.length
      ? providers.map((p) => {
          if (p === "github") return '<span class="role-pill">GitHub' + (u.github_login ? ' @' + escapeHtml(u.github_login) : '') + '</span>';
          return '<span class="role-pill">' + escapeHtml(providerLabel(p)) + '</span>';
        }).join("")
      : '<span class="list-sub">—</span>';
    const unlinkButtons = providers.map((p) => {
      const disabled = providers.length <= 1;
      return '<button type="button" class="mini-btn" data-user-action="unlink" data-user-id="' + escapeHtml(u.user_id) +
        '" data-provider="' + escapeHtml(p) + '"' + (disabled ? ' disabled title="Cannot unlink the only remaining login method"' : '') +
        '>Unlink ' + escapeHtml(providerLabel(p)) + '</button>';
    }).join("");
    const isSelf = u.user_id === selfId;
    const displayName = u.display_name || u.email || "Account";
    const avatar = u.avatar_url
      ? '<img class="avatar-sm" src="' + escapeHtml(u.avatar_url) + '" alt="" />'
      : '<span class="avatar-initials">' + escapeHtml(initialsFor(displayName)) + '</span>';
    const credCount = (u.credential_ids || []).length;
    const savedCount = (u.bookmarks || []).length;
    return (
      '<tr>' +
        '<td><div class="user-cell">' + avatar +
          '<div><div class="user-detail-name">' + escapeHtml(displayName) + '</div>' +
          '<div class="user-detail-email">' + escapeHtml(u.email || "") + '</div></div>' +
        '</div></td>' +
        '<td><span class="role-pill ' + escapeHtml(u.role || "") + '">' + escapeHtml(u.role || "") + '</span></td>' +
        '<td><div class="chip-row">' + providerChips + '</div></td>' +
        '<td><div class="mono-cell">' + escapeHtml(formatDateTime(u.last_login_at)) + '</div>' +
          '<div class="list-sub">Portal: ' + escapeHtml(u.last_portal || "—") + '</div></td>' +
        '<td class="mono-cell">' + escapeHtml(u.login_count != null ? u.login_count : 0) + '</td>' +
        '<td><div class="mono-cell">' + escapeHtml(credCount) + ' / ' + escapeHtml(savedCount) + '</div>' +
          '<div class="list-sub">creds / saved</div></td>' +
        '<td><div class="action-cell">' +
          '<button type="button" class="mini-btn" data-user-action="logs" data-user-email="' + escapeHtml(u.email || "") + '">Logs</button>' +
          '<button type="button" class="mini-btn" data-user-action="revoke" data-user-id="' + escapeHtml(u.user_id) + '" data-user-email="' + escapeHtml(u.email || "") + '">Revoke Sessions</button>' +
          unlinkButtons +
          '<button type="button" class="mini-btn danger" data-user-action="remove" data-user-id="' + escapeHtml(u.user_id) + '"' +
            (isSelf ? ' disabled title="You cannot remove your own identity"' : '') + '>Remove</button>' +
        '</div></td>' +
      '</tr>'
    );
  }).join("");

  body.onclick = (e) => {
    const btn = e.target.closest("[data-user-action]");
    if (!btn || btn.disabled) return;
    const action = btn.dataset.userAction;
    if (action === "logs") {
      state.adminLogFilters = { event_type: "ALL", status: "all", role: "all", q: btn.dataset.userEmail || "" };
      state.workspaceTab.admin = "logs";
      renderAdminTab("logs");
    } else if (action === "revoke") {
      revokeUserSessions(btn.dataset.userId, btn.dataset.userEmail || "");
    } else if (action === "unlink") {
      performUnlinkProvider(btn.dataset.userId, btn.dataset.provider);
    } else if (action === "remove") {
      const user = (state.adminUsers || []).filter((u) => u.user_id === btn.dataset.userId)[0];
      if (user) openRemoveModal(user);
    }
  };
}

async function revokeUserSessions(userId, email) {
  if (!window.confirm("Revoke all active sessions for " + (email || userId) + "? They will be signed out immediately.")) return;
  try {
    await apiFetch("/admin/users/" + encodeURIComponent(userId) + "/revoke-sessions", { method: "POST", body: {} });
    showToast("Sessions revoked for " + (email || userId) + ".", "ok");
    loadAdminOverview();
    loadAdminUsers();
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  }
}

async function performUnlinkProvider(userId, provider) {
  if (!window.confirm("Unlink " + providerLabel(provider) + " from this user? Their remaining provider will stay active.")) return;
  try {
    const data = await apiFetch(
      "/admin/users/" + encodeURIComponent(userId) + "/identities/" + encodeURIComponent(provider),
      { method: "DELETE" }
    );
    showToast(providerLabel(provider) + " unlinked. Remaining providers: " + ((data.user && data.user.providers) || []).join(", ") + ".", "ok");
    loadAdminOverview();
    loadAdminUsers();
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  }
}

async function performRemoveIdentity(userId, deleteCredentials, email) {
  try {
    const query = deleteCredentials ? { delete_credentials: "true" } : null;
    const data = await apiFetch("/admin/users/" + encodeURIComponent(userId), { method: "DELETE", query, body: {} });
    closeModal();
    showToast(
      "Identity " + (email || userId) + " removed. " +
      (data.deleted_credentials ? data.deleted_credentials + " credential(s) deleted." : (data.retained_credentials || 0) + " credential(s) retained with owner_removed."),
      "ok"
    );
    loadAdminOverview();
    loadAdminUsers();
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") showToast(err.message, "error");
  }
}

/* ------------------------------- Modal ----------------------------------- */

function closeModal() {
  const root = $("modalRoot");
  if (root) root.innerHTML = "";
  document.removeEventListener("keydown", handleModalKeydown);
  if (state.lastFocused && typeof state.lastFocused.focus === "function") {
    try { state.lastFocused.focus(); } catch (err) { /* ignore */ }
  }
}

function handleModalKeydown(e) {
  if (e.key === "Escape") closeModal();
}

function openRemoveModal(user) {
  const root = $("modalRoot");
  if (!root) return;
  state.lastFocused = document.activeElement;
  const email = user.email || "";
  const providers = Array.isArray(user.providers) ? user.providers : [];
  const unlinkButtons = providers.map((p) => {
    const disabled = providers.length <= 1;
    return '<button type="button" class="btn-secondary" data-modal-unlink="' + escapeHtml(p) + '"' + (disabled ? ' disabled title="Only remaining login method"' : '') +
      '>Unlink ' + escapeHtml(providerLabel(p)) + '</button>';
  }).join("") || '<span class="list-sub">No linked providers.</span>';

  root.innerHTML =
    '<div class="modal-backdrop" data-modal-backdrop>' +
      '<div class="modal" role="dialog" aria-modal="true" aria-labelledby="removeModalTitle">' +
        '<div class="modal-head">' +
          '<h3 class="modal-title" id="removeModalTitle">Remove Identity</h3>' +
          '<button type="button" class="modal-close" data-modal-close aria-label="Close dialog">✕</button>' +
        '</div>' +
        '<p class="modal-sub">Manage login methods for <code>' + escapeHtml(email || user.user_id) + '</code>. ' +
          'Linked providers: ' + escapeHtml(providers.join(", ") || "none") + '.</p>' +
        '<div class="modal-section">' +
          '<h4>Option A — Unlink a single provider</h4>' +
          '<p>Remove one Google or GitHub lock while keeping the account and its remaining sign-in method. Disabled when only one login method remains.</p>' +
          '<div class="modal-actions" style="justify-content: flex-start;">' + unlinkButtons + '</div>' +
        '</div>' +
        '<div class="modal-section">' +
          '<h4>Option B — Permanently remove entire identity</h4>' +
          '<p>Deletes <code>USER#</code> and all <code>IDENTITY#</code> locks, revokes active sessions immediately, and records an <code>IDENTITY_REMOVED</code> audit event. Minted GC- credentials are kept intact with <code>owner_removed: true</code> unless you opt in below.</p>' +
          '<label class="modal-check"><input type="checkbox" id="removeDeleteCreds" /> Also delete minted GC- credentials</label>' +
          '<div class="field-wrap"><label for="removeConfirmEmail">Type the account email to confirm</label>' +
            '<input type="text" id="removeConfirmEmail" placeholder="' + escapeHtml(email) + '" autocomplete="off" spellcheck="false" /></div>' +
        '</div>' +
        '<div class="modal-actions">' +
          '<button type="button" class="btn-secondary" data-modal-close>Cancel</button>' +
          '<button type="button" class="btn-danger" id="removeConfirmBtn" disabled>Remove Identity</button>' +
        '</div>' +
      '</div>' +
    '</div>';

  const backdrop = root.querySelector("[data-modal-backdrop]");
  const confirmInput = $("removeConfirmEmail");
  const confirmBtn = $("removeConfirmBtn");
  const deleteCheckbox = $("removeDeleteCreds");
  const updateConfirmState = () => {
    const typed = confirmInput ? confirmInput.value.trim().toLowerCase() : "";
    if (confirmBtn) confirmBtn.disabled = !email || typed !== email.toLowerCase();
  };
  if (confirmInput) {
    confirmInput.addEventListener("input", updateConfirmState);
    setTimeout(() => { try { confirmInput.focus(); } catch (err) { /* ignore */ } }, 30);
  }
  if (confirmBtn) confirmBtn.addEventListener("click", () => {
    performRemoveIdentity(user.user_id, !!(deleteCheckbox && deleteCheckbox.checked), email);
  });
  root.querySelectorAll("[data-modal-close]").forEach((btn) => btn.addEventListener("click", closeModal));
  if (backdrop) backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeModal(); });
  root.querySelectorAll("[data-modal-unlink]").forEach((btn) => btn.addEventListener("click", () => {
    if (btn.disabled) return;
    const provider = btn.dataset.modalUnlink;
    closeModal();
    performUnlinkProvider(user.user_id, provider);
  }));
  document.addEventListener("keydown", handleModalKeydown);
}

/* ------------------------------ Admin logs ------------------------------- */

async function loadAdminLogs() {
  const body = $("adminLogsBody");
  if (!body) return;
  const f = state.adminLogFilters || { event_type: "ALL", status: "all", role: "all", q: "" };
  try {
    const data = await apiFetch("/admin/logs", {
      query: {
        event_type: f.event_type && f.event_type !== "ALL" ? f.event_type : "",
        status: f.status && f.status !== "all" ? f.status : "",
        role: f.role && f.role !== "all" ? f.role : "",
        q: f.q || "",
      },
    });
    state.adminLogs = data.logs || [];
    renderAdminLogs();
  } catch (err) {
    if (err.code !== "SESSION_REVOKED") {
      body.innerHTML = '<tr><td colspan="7">' + escapeHtml(err.message) + '</td></tr>';
    }
  }
}

function renderAdminLogs() {
  const body = $("adminLogsBody");
  if (!body) return;
  const logs = state.adminLogs || [];
  if (!logs.length) {
    body.innerHTML = '<tr><td colspan="7">No activity logs match the current filters.</td></tr>';
    return;
  }
  body.innerHTML = logs.map((l) => {
    const status = String(l.status || "").toLowerCase();
    const actorRole = String(l.actor_role || "").toLowerCase();
    return (
      '<tr>' +
        '<td class="mono-cell">' + escapeHtml(formatDateTime(l.timestamp || l.created_at)) + '</td>' +
        '<td>' +
          '<div class="user-detail-name">' + escapeHtml(l.actor_email || "—") + '</div>' +
          '<div class="user-detail-email">' + escapeHtml(l.actor_user_id || "") + '</div>' +
          (actorRole ? '<span class="role-pill ' + escapeHtml(actorRole) + '">' + escapeHtml(actorRole) + '</span>' : '') +
        '</td>' +
        '<td><span class="portal-tag">' + escapeHtml(l.portal || "—") + '</span></td>' +
        '<td><span class="role-pill">' + escapeHtml(l.event_type || "") + '</span></td>' +
        '<td><span class="status-pill ' + escapeHtml(status) + '">' + escapeHtml(l.status || "") + '</span></td>' +
        '<td class="log-ua">' + escapeHtml(l.ip || "—") + (l.user_agent ? '<br>' + escapeHtml(l.user_agent) : '') + '</td>' +
        '<td class="log-detail"><strong>' + escapeHtml(l.target_id || "—") + '</strong><br>' + escapeHtml(l.detail || "") + '</td>' +
      '</tr>'
    );
  }).join("");
}

function exportAdminLogs() {
  const blob = new Blob([JSON.stringify(state.adminLogs || [], null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "git-cred-activity-logs.json";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(a.href);
  showToast("Exported " + (state.adminLogs || []).length + " activity log entries.", "ok");
}

/* --------------------------- Shared navigation --------------------------- */

function handleBrandHome(e) {
  if (e) e.preventDefault();
  if (state.user && state.token) {
    showWorkspace();
  } else {
    showLanding();
  }
}

/* ------------------------------ Event wiring ----------------------------- */

function bindStaticEvents() {
  const brand = $("brandHome");
  if (brand) brand.addEventListener("click", handleBrandHome);

  const adminBtn = $("adminSignInBtn");
  if (adminBtn) adminBtn.addEventListener("click", () => openAuth("admin", "login"));

  const signOutBtn = $("signOutBtn");
  if (signOutBtn) signOutBtn.addEventListener("click", signOut);

  document.querySelectorAll("[data-portal-login]").forEach((btn) => {
    btn.addEventListener("click", () => openAuth(btn.dataset.portalLogin, "login"));
  });

  const switcher = $("portalSwitcher");
  if (switcher) {
    switcher.querySelectorAll("[data-switch-portal]").forEach((btn) => {
      btn.addEventListener("click", () => switchPortal(btn.dataset.switchPortal));
    });
  }

  const getStarted = $("getStartedBtn");
  if (getStarted) getStarted.addEventListener("click", () => {
    const cards = $("portalCards");
    if (cards) {
      try { cards.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "center" }); } catch (err) { /* ignore */ }
    }
  });

  const authSwitchPortal = $("authSwitchPortal");
  if (authSwitchPortal) authSwitchPortal.addEventListener("click", () => {
    state.authNotice = null;
    showLanding();
  });

  const authTabs = $("authTabs");
  if (authTabs) authTabs.addEventListener("click", (e) => {
    const tab = e.target.closest("[data-auth-mode]");
    if (!tab) return;
    state.authMode = tab.dataset.authMode;
    state.authNotice = null;
    renderAuthView();
  });

  const authBanner = $("authBanner");
  if (authBanner) authBanner.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-auth-action]");
    if (!btn) return;
    const action = btn.dataset.authAction;
    if (action === "switch-role-login") {
      state.authRole = btn.dataset.role || "student";
      state.authMode = "login";
      state.authNotice = null;
      renderAuthView();
    } else if (action === "switch-signup") {
      state.authMode = "signup";
      state.authNotice = null;
      renderAuthView();
    }
  });

  const githubBtn = $("githubBtn");
  if (githubBtn) githubBtn.addEventListener("click", startGitHubAuth);

  const companyInput = $("companyInput");
  if (companyInput) companyInput.addEventListener("input", () => {
    state.authCompany = companyInput.value;
  });

  window.addEventListener("hashchange", handleHashChange);
}

/* --------------------------------- Boot ---------------------------------- */

async function boot() {
  state.adminUserFilters = { role: "all", q: "" };
  state.adminLogFilters = { event_type: "ALL", status: "all", role: "all", q: "" };
  state.adminUsers = [];
  initFluidBackground();
  bindStaticEvents();

  // OAuth callback: keep ?code=&state= intact until the exchange finishes.
  const params = new URLSearchParams(window.location.search);
  if (params.has("code") || params.has("state") || params.has("error")) {
    const code = params.get("code") || "";
    const oauthState = params.get("state") || "";
    const oauthError = params.get("error");
    cleanOAuthQuery();
    if (oauthError) {
      state.authRole = "student";
      state.authMode = "login";
      state.authNotice = {
        code: "OAUTH_DENIED",
        type: "error",
        message: "GitHub sign-in was cancelled (" + oauthError + ").",
      };
      renderAuthView();
      return;
    }
    await finishGitHubCallback(code, oauthState);
    return;
  }

  const rawHash = window.location.hash || "";
  const isLegacyId = rawHash.indexOf("#id=") === 0;
  const legacyId = isLegacyId ? decodeURIComponent(rawHash.slice(4)).trim() : "";
  const route = legacyId ? { name: "proof", id: legacyId } : parseRoute(rawHash);

  if (state.token) {
    showLoading(true, "Restoring your session…");
    const resumed = await loadMeAndResume();
    showLoading(false);
    if (resumed) {
      await applyRoute(route);
      const canonical = currentRoute();
      if (canonical && window.location.hash !== canonical) {
        try { window.history.replaceState(null, "", canonical); lastRouteKey = canonical; } catch (err) { /* ignore */ }
      }
      return;
    }
    if (state.authNotice && state.view === "auth") {
      renderAuthView();
      return;
    }
  }

  if (legacyId) {
    openAuth("student", "login", "Sign in to inspect credential " + legacyId + ".", "info");
    try {
      window.history.replaceState(null, "", "#/proof/" + encodeURIComponent(legacyId));
      lastRouteKey = "#/proof/" + encodeURIComponent(legacyId);
    } catch (err) { /* ignore */ }
    return;
  }
  if (route && route.name === "auth") {
    openAuth(route.role, "login");
    return;
  }
  if (route && route.name !== "landing") {
    const role = route.name === "recruiter" ? "recruiter" : (route.name === "admin" ? "admin" : "student");
    const notice = route.name === "proof"
      ? "Sign in to inspect this credential."
      : "Sign in to continue to " + cap(role) + ".";
    openAuth(role, "login", notice, "info");
    return;
  }
  showLanding({ skipRoute: true });
  lastRouteKey = "#/";
  if (window.location.hash !== "#/" && window.location.hash !== "") {
    try { window.history.replaceState(null, "", "#/"); } catch (err) { /* ignore */ }
  }
  attachTiltSurfaces(document);
}

if (document.readyState === "loading") {
  window.addEventListener("DOMContentLoaded", boot);
} else {
  boot();
}
