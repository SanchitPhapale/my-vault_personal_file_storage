// ============================================================
// MyVault — frontend (vanilla JavaScript, no frameworks)
// Talks to the Express API in server.js. No secrets live here:
// the password is checked by the server, and the login session is an
// HTTP-only cookie that JavaScript cannot read.
// ============================================================

// ===============================
// STATE & HELPERS
// ===============================
const store = {
  get(k, d) {
    try {
      return localStorage.getItem(k) ?? d;
    } catch {
      return d;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem(k, v);
    } catch {}
  },
};

const State = {
  view: "files",
  currentFolderId: "root",
  folderPath: [{ id: "root", name: "Home" }],
  files: [],
  folders: [],
  total: 0,
  selectedIds: new Set(),
  lastSelectedId: null,
  viewMode: store.get("mv-view", "grid"),
  sortBy: store.get("mv-sort", "name-asc"),
  filter: "all",
  searchQuery: "",
  sessionExpiry: null,
  sessionTimer: null,
  csrf: "",
  config: { maxFileSize: 0, storageLimit: 0, maxConcurrentUploads: 3 },
  loadToken: 0,
};

const PAGE_SIZE = 200;
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function escapeHtml(str) {
  return String(str ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    sizes.length - 1,
  );
  return parseFloat((bytes / Math.pow(1024, i)).toFixed(1)) + " " + sizes[i];
}

function formatDate(ts) {
  if (!ts) return "--";
  return new Date(ts).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
}

function formatDateTime(ts) {
  if (!ts) return "--";
  return new Date(ts).toLocaleString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatTime(ts) {
  if (!ts) return "--";
  const diff = Date.now() - ts;
  if (diff < 0) return formatDate(ts);
  if (diff < 60000) return "just now";
  if (diff < 3600000) return Math.floor(diff / 60000) + "m ago";
  if (diff < 86400000) return Math.floor(diff / 3600000) + "h ago";
  if (diff < 604800000) return Math.floor(diff / 86400000) + "d ago";
  return formatDate(ts);
}

function formatDuration(sec) {
  if (!isFinite(sec) || sec < 0) return "";
  if (sec < 60) return Math.ceil(sec) + "s";
  if (sec < 3600)
    return Math.floor(sec / 60) + "m " + Math.ceil(sec % 60) + "s";
  return Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m";
}

const CATEGORY_LABELS = {
  documents: "Document",
  pdf: "PDF",
  presentations: "Presentation",
  spreadsheets: "Spreadsheet",
  images: "Image",
  videos: "Video",
  audio: "Audio",
  archives: "Archive",
  code: "Code",
  cad: "CAD / Engineering",
  models3d: "3D model",
  database: "Database",
  fonts: "Font",
  system: "System",
  certificates: "Certificate",
  other: "Other",
};
const ICON_CLASS = {
  pdf: "icon-pdf",
  images: "icon-img",
  videos: "icon-vid",
  audio: "icon-aud",
  archives: "icon-arc",
  code: "icon-code",
  cad: "icon-cad",
  models3d: "icon-cad",
  documents: "icon-doc",
  presentations: "icon-doc",
  spreadsheets: "icon-doc",
  database: "icon-other",
  fonts: "icon-other",
  system: "icon-other",
  certificates: "icon-other",
  other: "icon-other",
};
const fileIconClass = (f) => ICON_CLASS[f.category] || "icon-other";
const fileIconLabel = (f) => (f.ext ? f.ext.toUpperCase().slice(0, 4) : "FILE");
const isFolder = (item) => item.parentId !== undefined;

function matchesFilter(f) {
  if (State.filter === "all") return true;
  if (State.filter === "pdf") return f.category === "pdf";
  return f.group === State.filter;
}

function friendlyError(e) {
  return e && e.message ? e.message : "Something went wrong. Please try again.";
}

// ===============================
// API
// ===============================
async function api(path, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = { ...(opts.headers || {}) };
  if (opts.body && !(opts.body instanceof FormData))
    headers["Content-Type"] = "application/json";
  if (method !== "GET" && State.csrf) headers["X-CSRF-Token"] = State.csrf;
  let res;
  try {
    res = await fetch(path, {
      ...opts,
      method,
      headers,
      credentials: "same-origin",
    });
  } catch {
    throw new Error(
      "Cannot reach the server. Check your connection and try again.",
    );
  }
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {}
  if (res.status === 401 && data.code === "SESSION_EXPIRED") {
    showLogin();
    throw new Error("Your session has expired. Please log in again.");
  }
  if (!res.ok) {
    const err = new Error(data.error || "Request failed");
    err.status = res.status;
    err.code = data.code;
    err.data = data;
    throw err;
  }
  data.__total = parseInt(res.headers.get("X-Total-Count") || "-1", 10);
  return data;
}

// Run an action and show a friendly toast if it fails.
async function safe(fn) {
  try {
    return await fn();
  } catch (e) {
    toast(friendlyError(e), "error");
    return undefined;
  }
}

// ===============================
// AUTHENTICATION & SESSION
// ===============================
async function checkSession() {
  try {
    const data = await api("/api/auth/session");
    if (data.ok) {
      State.sessionExpiry = data.expires;
      State.csrf = data.csrf;
      await showApp();
      return true;
    }
  } catch {}
  return false;
}

async function login(password) {
  const data = await api("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ password }),
  });
  State.sessionExpiry = data.expires;
  State.csrf = data.csrf;
}

async function logout() {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch {}
  State.csrf = "";
  showLogin();
}

function startSessionTimer() {
  if (State.sessionTimer) clearInterval(State.sessionTimer);
  updateSessionDisplay();
  State.sessionTimer = setInterval(updateSessionDisplay, 1000);
}

function updateSessionDisplay() {
  if (!State.sessionExpiry) return;
  const remaining = State.sessionExpiry - Date.now();
  if (remaining <= 0) {
    logout();
    return;
  }
  const h = Math.floor(remaining / 3600000);
  const m = Math.floor((remaining % 3600000) / 60000);
  const s = Math.floor((remaining % 60000) / 1000);
  const text = [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
  const el = $("#sessionExpiry");
  if (el) el.textContent = `Session expires in ${text}`;
  const ind = $("#sessionIndicator .session-text");
  if (ind) ind.textContent = text;
  const btn = $("#sessionIndicator");
  if (btn) btn.title = `Secure session — expires in ${text}`;
}

function showLogin() {
  $("#loginScreen").classList.remove("hidden");
  $("#app").classList.add("hidden");
  if (State.sessionTimer) {
    clearInterval(State.sessionTimer);
    State.sessionTimer = null;
  }
  closeModal();
  $("#passwordInput").value = "";
}

async function showApp() {
  $("#loginScreen").classList.add("hidden");
  $("#app").classList.remove("hidden");
  startSessionTimer();
  try {
    const cfg = await api("/api/config");
    State.config = cfg;
  } catch {}
  UploadQueue.maxConcurrent = Math.min(
    6,
    Math.max(
      1,
      parseInt(
        store.get(
          "mv-concurrency",
          String(State.config.maxConcurrentUploads || 3),
        ),
        10,
      ) || 3,
    ),
  );
  loadView();
}

// ===============================
// FILE OPERATIONS
// ===============================
const downloadFile = (id) => {
  window.location.href = `/api/files/${id}/download`;
};
const downloadFolder = (id) => {
  window.location.href = `/api/folders/${id}/download`;
};

function findItem(id) {
  return (
    State.files.find((x) => x.id === id) ||
    State.folders.find((x) => x.id === id)
  );
}

async function toggleFavorite(item) {
  const kind = isFolder(item) ? "folders" : "files";
  await api(`/api/${kind}/${item.id}/favorite`, {
    method: "POST",
    body: JSON.stringify({ favorite: !item.favorite }),
  });
  toast(
    item.favorite ? "Removed from favorites" : "Added to favorites",
    "success",
  );
  loadView();
}

async function trashItem(item) {
  const kind = isFolder(item) ? "folders" : "files";
  await api(`/api/${kind}/${item.id}?permanent=false`, { method: "DELETE" });
  toast("Moved to Trash", "success");
  loadView();
}

async function renameItem(item, name) {
  const kind = isFolder(item) ? "folders" : "files";
  await api(`/api/${kind}/${item.id}`, {
    method: "PATCH",
    body: JSON.stringify({ name }),
  });
  toast(isFolder(item) ? "Folder renamed" : "File renamed", "success");
  loadView();
}

async function copyFile(item, folderId) {
  await api(`/api/files/${item.id}/copy`, {
    method: "POST",
    body: JSON.stringify({ folderId }),
  });
  toast("File copied", "success");
  loadView();
}

// ===============================
// UPLOAD SYSTEM
// ===============================
const UploadQueue = {
  items: [],
  maxConcurrent: 3,
  conflicts: [],
  dialogOpen: false,
};

function uploadFiles(fileList) {
  const folderId = State.currentFolderId;
  for (const file of Array.from(fileList)) {
    UploadQueue.items.push({
      id: Math.random().toString(36).slice(2),
      file,
      name: file.name,
      folderId,
      progress: 0,
      loaded: 0,
      status: "queued",
      onConflict: "ask",
      xhr: null,
      startedAt: 0,
      speed: 0,
      error: "",
    });
  }
  $("#uploadPanel").classList.remove("collapsed", "hidden");
  renderUploadList();
  processUploadQueue();
}

function processUploadQueue() {
  let active = UploadQueue.items.filter((i) => i.status === "uploading").length;
  for (const item of UploadQueue.items) {
    if (active >= UploadQueue.maxConcurrent) break;
    if (item.status === "queued") {
      uploadSingle(item);
      active++;
    }
  }
}

function renderUploadList() {
  const items = UploadQueue.items;
  $("#uploadPanel").classList.toggle("hidden", items.length === 0);
  const busy = items.filter((i) =>
    ["uploading", "queued", "conflict"].includes(i.status),
  ).length;
  $("#uploadPanelTitle").textContent = busy
    ? `Uploading ${busy} file${busy === 1 ? "" : "s"}`
    : "Uploads";
  $("#uploadList").innerHTML = items
    .map((item) => {
      let info;
      if (item.status === "done") info = "Complete";
      else if (item.status === "error")
        info = escapeHtml(item.error || "Failed");
      else if (item.status === "cancelled") info = "Cancelled";
      else if (item.status === "conflict") info = "Waiting for your choice";
      else if (item.status === "queued") info = "Queued";
      else {
        const left =
          item.speed > 0
            ? (item.file.size - item.loaded) / item.speed
            : Infinity;
        info = `${Math.round(item.progress)}% · ${formatBytes(item.speed)}/s${isFinite(left) ? " · " + formatDuration(left) + " left" : ""}`;
      }
      const actions =
        item.status === "uploading" || item.status === "queued"
          ? `<button class="upload-act" data-up-cancel="${item.id}">Cancel</button>`
          : item.status === "error" || item.status === "cancelled"
            ? `<button class="upload-act" data-up-retry="${item.id}">Retry</button>`
            : "";
      return `<div class="upload-item ${item.status === "done" ? "done" : item.status === "error" ? "error" : ""}">
        <div class="upload-item-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</div>
        <div class="upload-progress-bar"><div class="upload-progress-fill" style="width:${item.progress}%"></div></div>
        <div class="upload-progress-info"><span>${info}</span><span>${formatBytes(item.file.size)} ${actions}</span></div>
      </div>`;
    })
    .join("");
}

function finishUploadItem(item) {
  renderUploadList();
  processUploadQueue();
  if (
    UploadQueue.items.every(
      (i) => !["uploading", "queued", "conflict"].includes(i.status),
    )
  ) {
    setTimeout(() => {
      if (UploadQueue.items.every((i) => i.status === "done")) {
        $("#uploadPanel").classList.add("collapsed");
        UploadQueue.items = [];
        renderUploadList();
      }
    }, 3000);
  }
}

function uploadSingle(item) {
  item.status = "uploading";
  item.progress = 0;
  item.loaded = 0;
  item.error = "";
  item.startedAt = Date.now();
  renderUploadList();

  const fd = new FormData();
  fd.append("folderId", item.folderId);
  fd.append("name", item.name); // UTF-8 safe copy of the filename
  fd.append("onConflict", item.onConflict);
  fd.append("files", item.file, item.name);

  const xhr = new XMLHttpRequest();
  item.xhr = xhr;
  let lastRender = 0;
  xhr.upload.addEventListener("progress", (e) => {
    if (!e.lengthComputable) return;
    item.loaded = e.loaded;
    item.progress = (e.loaded / e.total) * 100;
    item.speed = e.loaded / Math.max(0.5, (Date.now() - item.startedAt) / 1000);
    if (Date.now() - lastRender > 250) {
      lastRender = Date.now();
      renderUploadList();
    }
  });
  xhr.addEventListener("load", () => {
    let data = {};
    try {
      data = JSON.parse(xhr.responseText);
    } catch {}
    if (xhr.status >= 200 && xhr.status < 300) {
      item.status = "done";
      item.progress = 100;
      toast(`${item.name} uploaded`, "success");
      for (const n of data.notes || [])
        toast(
          `"${n.name}" has the same content as "${n.sameContentAs}"`,
          "info",
        );
      if (
        (State.view === "files" && State.currentFolderId === item.folderId) ||
        State.view === "recent"
      )
        loadView();
      else loadStats();
    } else if (xhr.status === 409 && data.code === "DUPLICATE") {
      item.status = "conflict";
      UploadQueue.conflicts.push(item);
      showNextConflict();
    } else if (xhr.status === 401) {
      item.status = "error";
      item.error = "Session expired";
      showLogin();
    } else {
      item.status = "error";
      item.error = data.error || "Upload failed";
      toast(`${item.name}: ${item.error}`, "error");
    }
    finishUploadItem(item);
  });
  xhr.addEventListener("error", () => {
    item.status = "error";
    item.error = "Network problem";
    toast(`${item.name} upload failed — network problem`, "error");
    finishUploadItem(item);
  });
  xhr.addEventListener("abort", () => {
    item.status = "cancelled";
    finishUploadItem(item);
  });
  xhr.open("POST", "/api/files/upload");
  xhr.setRequestHeader("X-CSRF-Token", State.csrf);
  xhr.send(fd);
}

function showNextConflict() {
  if (UploadQueue.dialogOpen || !UploadQueue.conflicts.length) return;
  const item = UploadQueue.conflicts.shift();
  UploadQueue.dialogOpen = true;
  const resolve = (choice) => {
    UploadQueue.dialogOpen = false;
    closeModal();
    if (choice === "cancel") item.status = "cancelled";
    else {
      item.onConflict = choice;
      item.status = "queued";
    }
    renderUploadList();
    processUploadQueue();
    showNextConflict();
  };
  showModal({
    title: "A file with this name already exists.",
    body: `<p class="modal-text"><strong>${escapeHtml(item.name)}</strong> is already in this folder. What would you like to do?</p>`,
    footer: `<button class="btn-ghost" data-act="c-cancel">Cancel</button><button class="btn-ghost" data-act="c-keep">Keep Both</button><button class="btn-danger" data-act="c-replace">Replace</button>`,
    onMount: (root) => {
      root.querySelector('[data-act="c-cancel"]').onclick = () =>
        resolve("cancel");
      root.querySelector('[data-act="c-keep"]').onclick = () =>
        resolve("keep-both");
      root.querySelector('[data-act="c-replace"]').onclick = () =>
        resolve("replace");
    },
    onClose: () => {
      if (UploadQueue.dialogOpen) {
        UploadQueue.dialogOpen = false;
        item.status = "cancelled";
        renderUploadList();
        showNextConflict();
      }
    },
  });
}

function setupUpload() {
  const fileInput = $("#fileInput");
  $("#uploadBtn").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", (e) => {
    if (e.target.files.length) uploadFiles(e.target.files);
    fileInput.value = "";
  });

  $("#uploadList").addEventListener("click", (e) => {
    const cancel = e.target.closest("[data-up-cancel]");
    const retry = e.target.closest("[data-up-retry]");
    if (cancel) {
      const item = UploadQueue.items.find(
        (i) => i.id === cancel.dataset.upCancel,
      );
      if (item?.xhr && item.status === "uploading") item.xhr.abort();
      else if (item) {
        item.status = "cancelled";
        finishUploadItem(item);
      }
    }
    if (retry) {
      const item = UploadQueue.items.find(
        (i) => i.id === retry.dataset.upRetry,
      );
      if (item) {
        item.status = "queued";
        item.onConflict = "ask";
        renderUploadList();
        processUploadQueue();
      }
    }
  });

  // Drag & drop — only react to real files being dragged in.
  let dragCounter = 0;
  const hasFiles = (e) =>
    e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files");
  document.addEventListener("dragenter", (e) => {
    if (!hasFiles(e) || $("#app").classList.contains("hidden")) return;
    dragCounter++;
    $("#dropOverlay").classList.remove("hidden");
  });
  document.addEventListener("dragleave", (e) => {
    if (!hasFiles(e)) return;
    dragCounter = Math.max(0, dragCounter - 1);
    if (!dragCounter) $("#dropOverlay").classList.add("hidden");
  });
  document.addEventListener("dragover", (e) => {
    if (hasFiles(e)) e.preventDefault();
  });
  document.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragCounter = 0;
    $("#dropOverlay").classList.add("hidden");
    if ($("#app").classList.contains("hidden")) return;
    if (e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files);
  });
  $("#uploadPanelToggle").addEventListener("click", () =>
    $("#uploadPanel").classList.toggle("collapsed"),
  );
}

// ===============================
// SEARCH
// ===============================
let searchDebounce;
function setupSearch() {
  $("#searchInput").addEventListener("input", (e) => {
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(() => {
      State.searchQuery = e.target.value.trim();
      if (State.searchQuery) {
        State.view = "search";
        loadView();
      } else if (State.view === "search") {
        State.view = "files";
        loadView();
      }
    }, 300);
  });
}

// ===============================
// FOLDERS & NAVIGATION
// ===============================
async function createFolder(name) {
  await api("/api/folders", {
    method: "POST",
    body: JSON.stringify({ name, parentId: State.currentFolderId }),
  });
  toast("Folder created", "success");
  if (State.view !== "files") State.view = "files";
  loadView();
}

async function openFolder(folderId) {
  const wasHere =
    State.view === "files" &&
    State.folders.find(
      (f) => f.id === folderId && f.parentId === State.currentFolderId,
    );
  if (wasHere) State.folderPath.push({ id: folderId, name: wasHere.name });
  else {
    const chain = await safe(() => api(`/api/folders/${folderId}/path`));
    if (!chain) return;
    State.folderPath = chain;
  }
  State.currentFolderId = folderId;
  State.view = "files";
  $("#searchInput").value = "";
  State.searchQuery = "";
  loadView();
}

function navigateTo(index) {
  State.folderPath = State.folderPath.slice(0, index + 1);
  State.currentFolderId = State.folderPath[State.folderPath.length - 1].id;
  loadView();
}

function goHome(view) {
  State.view = view;
  State.currentFolderId = "root";
  State.folderPath = [{ id: "root", name: "Home" }];
  $("#searchInput").value = "";
  State.searchQuery = "";
  closeSidebar();
  loadView();
}

function closeSidebar() {
  $("#sidebar").classList.remove("open");
  $("#sidebarOverlay").classList.remove("show");
}

// ===============================
// PREVIEW
// ===============================
async function previewFile(id) {
  let f = findItem(id);
  if (!f || isFolder(f)) f = await safe(() => api(`/api/files/${id}`));
  if (!f) return;
  const url = `/api/files/${f.id}/preview`;
  let content = "";
  let onMount;
  switch (f.previewKind) {
    case "image":
    case "svg":
      content = `<img src="${url}" alt="${escapeHtml(f.name)}" />`;
      break;
    case "pdf":
      content = `<iframe src="${url}" title="${escapeHtml(f.name)}"></iframe>`;
      break;
    case "video":
      content = `<video controls autoplay src="${url}"></video>`;
      break;
    case "audio":
      content = `<audio controls autoplay src="${url}"></audio>`;
      break;
    case "text":
      content = `<div class="preview-text" id="previewText">Loading…</div>`;
      onMount = async () => {
        try {
          const res = await fetch(url, { credentials: "same-origin" });
          if (!res.ok) throw new Error();
          const text = await res.text();
          const el = $("#previewText");
          if (el)
            el.textContent =
              text +
              (res.headers.get("X-Preview-Truncated")
                ? "\n\n… (preview shows the first 2 MB — download for the full file)"
                : "");
        } catch {
          const el = $("#previewText");
          if (el) el.textContent = "Preview unavailable";
        }
      };
      break;
    default:
      content = `<div class="preview-unsupported">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
        <p class="preview-title">Preview unavailable</p>
        <p>This file type can't be shown in the browser, but it is safely stored.</p>
      </div>`;
  }
  showModal({
    title: f.name,
    className: "preview-modal",
    body: `<div class="preview-container">${content}</div>`,
    footer: `<button class="btn-ghost" data-modal-close>Close</button><button class="btn-primary" data-act="dl">Download File</button>`,
    onMount: (root) => {
      root.querySelector('[data-act="dl"]').onclick = () => downloadFile(f.id);
      if (onMount) onMount();
    },
  });
}

// ===============================
// MODALS, MENUS, TOASTS
// ===============================
let modalReturnFocus = null;
let modalOnClose = null;

function showModal({ title, body, footer, className, onMount, onClose }) {
  closeModal(true);
  modalReturnFocus = document.activeElement;
  modalOnClose = onClose || null;
  const root = $("#modalRoot");
  root.innerHTML = `
    <div class="modal-backdrop">
      <div class="modal ${className || ""}" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
        <div class="modal-header">
          <div class="modal-title" id="modalTitle">${escapeHtml(title || "")}</div>
          <button class="modal-close" data-modal-close aria-label="Close dialog">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </div>
        <div class="modal-body">${body || ""}</div>
        ${footer ? `<div class="modal-footer">${footer}</div>` : ""}
      </div>
    </div>`;
  const backdrop = root.querySelector(".modal-backdrop");
  backdrop.addEventListener("mousedown", (e) => {
    if (e.target === backdrop) closeModal();
  });
  root
    .querySelectorAll("[data-modal-close]")
    .forEach((b) => b.addEventListener("click", () => closeModal()));
  if (onMount) onMount(root);
  const focusTarget =
    root.querySelector("input, select, .btn-primary, .btn-danger") ||
    root.querySelector("button");
  if (focusTarget) focusTarget.focus();
}

function closeModal(silent) {
  const root = $("#modalRoot");
  if (!root.innerHTML) return;
  const cb = modalOnClose;
  modalOnClose = null;
  root.innerHTML = "";
  if (!silent) {
    if (modalReturnFocus && modalReturnFocus.focus)
      try {
        modalReturnFocus.focus();
      } catch {}
    if (cb) cb();
  }
}

function confirmModal({
  title,
  message,
  confirmText,
  confirmClass,
  onConfirm,
}) {
  showModal({
    title,
    body: `<p class="modal-text">${escapeHtml(message)}</p>`,
    footer: `<button class="btn-ghost" data-modal-close>Cancel</button><button class="${confirmClass || "btn-primary"}" data-act="ok">${escapeHtml(confirmText || "Confirm")}</button>`,
    onMount: (root) => {
      root.querySelector('[data-act="ok"]').addEventListener("click", () => {
        closeModal(true);
        safe(onConfirm);
      });
    },
  });
}

function promptModal({ title, label, value, confirmText, onConfirm }) {
  showModal({
    title,
    body: `<label class="modal-detail-label" for="promptInput">${escapeHtml(label)}</label><input class="modal-input" id="promptInput" maxlength="255" value="${escapeHtml(value || "")}" autocomplete="off" />`,
    footer: `<button class="btn-ghost" data-modal-close>Cancel</button><button class="btn-primary" data-act="ok">${escapeHtml(confirmText || "Save")}</button>`,
    onMount: (root) => {
      const input = root.querySelector("#promptInput");
      const submit = () => {
        const v = input.value.trim();
        if (!v) return;
        closeModal(true);
        safe(() => onConfirm(v));
      };
      input.select();
      input.addEventListener("keydown", (e) => e.key === "Enter" && submit());
      root.querySelector('[data-act="ok"]').addEventListener("click", submit);
    },
  });
}

function showContextMenu(e, items) {
  e.preventDefault();
  closeContextMenu();
  const menu = document.createElement("div");
  menu.className = "context-menu";
  menu.id = "contextMenu";
  menu.setAttribute("role", "menu");
  menu.innerHTML = items
    .map((item, i) =>
      item.separator
        ? '<div class="context-separator" role="separator"></div>'
        : `<button class="context-item ${item.danger ? "danger" : ""}" role="menuitem" data-ctx="${i}">${item.icon || ""}<span>${escapeHtml(item.label)}</span></button>`,
    )
    .join("");
  document.body.appendChild(menu);
  const w = menu.offsetWidth,
    h = menu.offsetHeight;
  menu.style.left =
    Math.max(8, Math.min(e.clientX, window.innerWidth - w - 8)) + "px";
  menu.style.top =
    Math.max(8, Math.min(e.clientY, window.innerHeight - h - 8)) + "px";
  menu.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-ctx]");
    if (!btn) return;
    ev.stopPropagation();
    closeContextMenu();
    safe(items[parseInt(btn.dataset.ctx, 10)].action);
  });
  menu.addEventListener("keydown", (ev) => {
    const btns = [...menu.querySelectorAll("button")];
    const i = btns.indexOf(document.activeElement);
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      btns[(i + 1) % btns.length].focus();
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      btns[(i - 1 + btns.length) % btns.length].focus();
    }
  });
  menu.querySelector("button")?.focus();
  setTimeout(
    () => document.addEventListener("click", closeContextMenu, { once: true }),
    0,
  );
}

function closeContextMenu() {
  $("#contextMenu")?.remove();
}

function toast(message, type = "info") {
  const container = $("#toastContainer");
  const t = document.createElement("div");
  t.className = `toast ${type}`;
  t.setAttribute("role", type === "error" ? "alert" : "status");
  const colour =
    type === "success" ? "#34d399" : type === "error" ? "#f87171" : "#4f7cff";
  const icon =
    type === "success"
      ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="${colour}" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>`
      : type === "error"
        ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="${colour}" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`
        : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="${colour}" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`;
  t.innerHTML = `${icon}<span>${escapeHtml(message)}</span>`;
  if (store.get("mv-toasts", "on") === "off" && type !== "error") return;
  container.appendChild(t);
  setTimeout(
    () => {
      t.classList.add("removing");
      setTimeout(() => t.remove(), 300);
    },
    type === "error" ? 5000 : 3000,
  );
}

// ===============================
// THEME & PREFERENCES
// ===============================
const ACCENTS = {
  blue: ["#4f7cff", "#6a8fff"],
  teal: ["#0d9488", "#14b8a6"],
  green: ["#16a34a", "#22c55e"],
  orange: ["#ea580c", "#f97316"],
  rose: ["#e11d48", "#f43f5e"],
};
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

function applyTheme(pref) {
  const resolved =
    pref === "system" ? (systemDark.matches ? "dark" : "light") : pref;
  document.documentElement.setAttribute("data-theme", resolved);
  store.set("mv-theme", pref);
  $$("[data-theme-pref]").forEach((b) =>
    b.classList.toggle("active", b.dataset.themePref === pref),
  );
}

function applyAccent(name) {
  const [a, h] = ACCENTS[name] || ACCENTS.blue;
  const root = document.documentElement.style;
  root.setProperty("--accent", a);
  root.setProperty("--accent-hover", h);
  root.setProperty("--accent-soft", a + "1f");
  store.set("mv-accent", name);
}

function applyCompact(on) {
  document.body.classList.toggle("compact", !!on);
  store.set("mv-compact", on ? "on" : "off");
}

function setupTheme() {
  applyTheme(store.get("mv-theme", "dark"));
  applyAccent(store.get("mv-accent", "blue"));
  applyCompact(store.get("mv-compact", "off") === "on");
  systemDark.addEventListener("change", () => {
    if (store.get("mv-theme", "dark") === "system") applyTheme("system");
  });
}

// ===============================
// VIEW LOADING
// ===============================
async function loadView() {
  const token = ++State.loadToken;
  State.selectedIds.clear();
  State.lastSelectedId = null;
  updateSelectionBar();
  closeContextMenu();
  $$(".nav-item, .mnav-item").forEach((n) =>
    n.classList.toggle("active", n.dataset.view === State.view),
  );

  const isListView = [
    "files",
    "search",
    "recent",
    "favorites",
    "trash",
  ].includes(State.view);
  $("#contentHeader").style.display = isListView ? "" : "none";
  $("#filterGroup").style.display = [
    "files",
    "search",
    "favorites",
    "recent",
  ].includes(State.view)
    ? ""
    : "none";
  $("#statsBar").style.display = ["files", "recent", "favorites"].includes(
    State.view,
  )
    ? ""
    : "none";

  try {
    switch (State.view) {
      case "files": {
        const qs = new URLSearchParams({
          folderId: State.currentFolderId,
          sort: State.sortBy,
          limit: PAGE_SIZE,
        });
        if (State.filter !== "all") qs.set("type", State.filter);
        const [files, folders] = await Promise.all([
          api(`/api/files?${qs}`),
          api(
            `/api/folders?parentId=${encodeURIComponent(State.currentFolderId)}`,
          ),
        ]);
        if (token !== State.loadToken) return;
        State.files = files;
        State.total = files.__total >= 0 ? files.__total : files.length;
        State.folders = State.filter === "all" ? folders : [];
        renderBreadcrumb();
        renderFiles();
        break;
      }
      case "search": {
        const qs = new URLSearchParams({
          q: State.searchQuery,
          type: State.filter,
          limit: PAGE_SIZE,
        });
        const data = await api(`/api/search?${qs}`);
        if (token !== State.loadToken) return;
        State.files = data.files;
        State.folders = data.folders;
        State.total = data.total;
        renderBreadcrumb(
          `Search results for “${escapeHtml(State.searchQuery)}”`,
        );
        renderFiles();
        break;
      }
      case "recent":
        State.files = await api("/api/recent");
        State.folders = [];
        State.total = State.files.length;
        if (token !== State.loadToken) return;
        renderBreadcrumb("Recent");
        renderFiles();
        break;
      case "favorites": {
        const data = await api("/api/favorites");
        if (token !== State.loadToken) return;
        State.files = data.files;
        State.folders = data.folders;
        State.total = data.files.length;
        renderBreadcrumb("Favorites");
        renderFiles();
        break;
      }
      case "trash": {
        const data = await api("/api/trash");
        if (token !== State.loadToken) return;
        State.files = data.files;
        State.folders = data.folders;
        State.total = data.files.length;
        renderBreadcrumb("Trash");
        renderFiles();
        break;
      }
      case "shared":
        await renderSharedLinks();
        break;
      case "storage":
        await renderStorage();
        break;
      case "activity":
        await renderActivity();
        break;
      case "settings":
        renderSettings();
        break;
      case "more":
        renderMore();
        break;
    }
  } catch (e) {
    if (token !== State.loadToken) return;
    $("#fileArea").innerHTML =
      `<div class="empty-state"><h3>Couldn't load this view</h3><p>${escapeHtml(friendlyError(e))}</p><button class="btn-primary" data-act="retry-load">Try again</button></div>`;
  }
  if (token === State.loadToken) loadStats();
}

async function loadMore() {
  const qs = new URLSearchParams({
    folderId: State.currentFolderId,
    sort: State.sortBy,
    limit: PAGE_SIZE,
    skip: State.files.length,
  });
  if (State.filter !== "all") qs.set("type", State.filter);
  let more;
  if (State.view === "search") {
    const data = await api(
      `/api/search?${new URLSearchParams({ q: State.searchQuery, type: State.filter, limit: PAGE_SIZE, skip: State.files.length })}`,
    );
    more = data.files;
  } else more = await api(`/api/files?${qs}`);
  State.files = State.files.concat(more);
  renderFiles();
}

function renderBreadcrumb(label) {
  const bc = $("#breadcrumb");
  if (label) {
    bc.innerHTML = `<span class="breadcrumb-item current">${label}</span>`;
    return;
  }
  bc.innerHTML = State.folderPath
    .map((f, i) => {
      const isLast = i === State.folderPath.length - 1;
      return `<button class="breadcrumb-item ${isLast ? "current" : ""}" data-nav="${i}" ${isLast ? 'aria-current="page"' : ""}>${escapeHtml(f.name)}</button>${isLast ? "" : '<span class="breadcrumb-sep">/</span>'}`;
    })
    .join("");
}

function getSortedItems() {
  const files = State.files.filter(matchesFilter);
  const cmp =
    {
      "name-asc": (a, b) =>
        a.name.localeCompare(b.name, undefined, {
          numeric: true,
          sensitivity: "base",
        }),
      "name-desc": (a, b) =>
        b.name.localeCompare(a.name, undefined, {
          numeric: true,
          sensitivity: "base",
        }),
      newest: (a, b) => (b.createdAt || 0) - (a.createdAt || 0),
      oldest: (a, b) => (a.createdAt || 0) - (b.createdAt || 0),
      largest: (a, b) => (b.size || 0) - (a.size || 0),
      smallest: (a, b) => (a.size || 0) - (b.size || 0),
      type: (a, b) =>
        (a.ext || "").localeCompare(b.ext || "") ||
        a.name.localeCompare(b.name),
      modified: (a, b) => (b.updatedAt || 0) - (a.updatedAt || 0),
    }[State.sortBy] || ((a, b) => a.name.localeCompare(b.name));
  if (State.view !== "recent") files.sort(cmp);
  const folders = [...State.folders].sort((a, b) =>
    a.name.localeCompare(b.name, undefined, {
      numeric: true,
      sensitivity: "base",
    }),
  );
  return { files, folders };
}

const DOTS =
  '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="12" cy="19" r="2"/></svg>';
const FOLDER_SVG = (s) =>
  `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-3H5a2 2 0 0 0-2 2z"/></svg>`;

function renderFiles() {
  const area = $("#fileArea");
  const { files, folders } = getSortedItems();
  const all = [...folders, ...files];
  State.displayOrder = all.map((x) => x.id);
  if (!all.length) {
    area.innerHTML = renderEmptyState();
    return;
  }
  const trashBar =
    State.view === "trash"
      ? `<div class="trash-bar"><span>Items in Trash still use storage until you delete them permanently.</span><button class="btn-danger" data-act="empty-trash">Empty Trash</button></div>`
      : "";
  const more =
    State.files.length < State.total &&
    State.view !== "favorites" &&
    State.view !== "trash"
      ? `<div class="load-more"><button class="btn-ghost" data-act="load-more">Load more (${State.files.length} of ${State.total})</button></div>`
      : "";
  if (State.viewMode === "grid") {
    area.innerHTML = `${trashBar}<div class="file-grid">${all.map((i) => (isFolder(i) ? folderCard(i) : fileCard(i))).join("")}</div>${more}`;
  } else {
    area.innerHTML = `${trashBar}
      <div class="file-list">
        <div class="file-row file-row-header"><span></span><span></span><span>Name</span><span class="col-size">Size</span><span class="col-type">Type</span><span class="col-modified">Modified</span><span></span></div>
        ${all.map((i) => (isFolder(i) ? folderRow(i) : fileRow(i))).join("")}
      </div>${more}`;
  }
}

const showLocation = () =>
  ["search", "recent", "favorites", "trash"].includes(State.view);
const thumbUrl = (f) =>
  f.previewKind === "image" || f.previewKind === "svg"
    ? `/api/files/${f.id}/preview?thumb=1`
    : "";

function checkbox(id, cls) {
  return `<input type="checkbox" class="${cls}" data-select="${id}" aria-label="Select" ${State.selectedIds.has(id) ? "checked" : ""} />`;
}

function fileCard(f) {
  const t = thumbUrl(f);
  return `<div class="file-card ${State.selectedIds.has(f.id) ? "selected" : ""}" data-id="${f.id}" data-type="file" tabindex="0">
    ${checkbox(f.id, "file-card-checkbox")}
    ${f.favorite ? '<span class="file-card-fav" title="Favorite">★</span>' : ""}
    <button class="file-card-menu" data-menu="${f.id}" aria-label="Actions for ${escapeHtml(f.name)}">${DOTS}</button>
    ${t ? `<img class="file-card-thumb" src="${t}" alt="" loading="lazy" />` : `<div class="file-card-icon ${fileIconClass(f)}">${fileIconLabel(f)}</div>`}
    <div class="file-card-name" title="${escapeHtml(f.name)}">${escapeHtml(f.name)}</div>
    <div class="file-card-meta">${formatBytes(f.size)} · ${formatTime(f.updatedAt)}</div>
    ${showLocation() && f.location ? `<div class="file-card-meta loc" title="${escapeHtml(f.location)}">${escapeHtml(f.location)}</div>` : ""}
  </div>`;
}

function folderCard(f) {
  return `<div class="file-card ${State.selectedIds.has(f.id) ? "selected" : ""}" data-id="${f.id}" data-type="folder" tabindex="0">
    ${checkbox(f.id, "file-card-checkbox")}
    ${f.favorite ? '<span class="file-card-fav" title="Favorite">★</span>' : ""}
    <button class="file-card-menu" data-menu="${f.id}" aria-label="Actions for ${escapeHtml(f.name)}">${DOTS}</button>
    <div class="file-card-icon icon-folder">${FOLDER_SVG(28)}</div>
    <div class="file-card-name" title="${escapeHtml(f.name)}">${escapeHtml(f.name)}</div>
    <div class="file-card-meta">Folder · ${formatTime(f.updatedAt)}</div>
    ${showLocation() && f.location ? `<div class="file-card-meta loc" title="${escapeHtml(f.location)}">${escapeHtml(f.location)}</div>` : ""}
  </div>`;
}

function fileRow(f) {
  const t = thumbUrl(f);
  return `<div class="file-row ${State.selectedIds.has(f.id) ? "selected" : ""}" data-id="${f.id}" data-type="file" tabindex="0">
    ${checkbox(f.id, "file-row-checkbox")}
    ${t ? `<img class="file-row-thumb" src="${t}" alt="" loading="lazy" />` : `<div class="file-row-icon ${fileIconClass(f)}">${fileIconLabel(f)}</div>`}
    <span class="file-row-name" title="${escapeHtml(f.name)}">${f.favorite ? "★ " : ""}${escapeHtml(f.name)}${showLocation() && f.location ? `<small class="loc">${escapeHtml(f.location)}</small>` : ""}</span>
    <span class="file-row-meta col-size">${formatBytes(f.size)}</span>
    <span class="file-row-meta col-type">${escapeHtml(CATEGORY_LABELS[f.category] || "File")}${f.ext ? " · ." + escapeHtml(f.ext) : ""}</span>
    <span class="file-row-meta col-modified">${formatTime(f.updatedAt)}</span>
    <button class="file-row-menu" data-menu="${f.id}" aria-label="Actions for ${escapeHtml(f.name)}">${DOTS}</button>
  </div>`;
}

function folderRow(f) {
  return `<div class="file-row ${State.selectedIds.has(f.id) ? "selected" : ""}" data-id="${f.id}" data-type="folder" tabindex="0">
    ${checkbox(f.id, "file-row-checkbox")}
    <div class="file-row-icon icon-folder">${FOLDER_SVG(22)}</div>
    <span class="file-row-name" title="${escapeHtml(f.name)}">${f.favorite ? "★ " : ""}${escapeHtml(f.name)}${showLocation() && f.location ? `<small class="loc">${escapeHtml(f.location)}</small>` : ""}</span>
    <span class="file-row-meta col-size">--</span>
    <span class="file-row-meta col-type">Folder</span>
    <span class="file-row-meta col-modified">${formatTime(f.updatedAt)}</span>
    <button class="file-row-menu" data-menu="${f.id}" aria-label="Actions for ${escapeHtml(f.name)}">${DOTS}</button>
  </div>`;
}

function renderEmptyState() {
  const svg = (inner) =>
    `<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">${inner}</svg>`;
  const wrap = (icon, h, p, extra = "") =>
    `<div class="empty-state">${icon}<h3>${h}</h3><p>${p}</p>${extra}</div>`;
  if (State.view === "trash")
    return wrap(
      svg(
        '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-2 14a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2L5 6"/>',
      ),
      "Trash is empty.",
      "Deleted items will appear here.",
    );
  if (State.view === "favorites")
    return wrap(
      svg(
        '<polygon points="12 2 15 9 22 9 17 14 19 21 12 17 5 21 7 14 2 9 9 9 12 2"/>',
      ),
      "No favorites yet",
      "Star files or folders to find them quickly here.",
    );
  if (State.view === "recent")
    return wrap(
      svg(
        '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/>',
      ),
      "Nothing recent",
      "Files you upload or open will appear here.",
    );
  if (State.view === "search")
    return wrap(
      svg(
        '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
      ),
      "No results found",
      "Try a different search term or filter.",
    );
  if (State.filter !== "all")
    return wrap(
      svg(
        '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>',
      ),
      "No matching files",
      "Nothing in this folder matches the selected filter.",
    );
  return wrap(
    svg(
      '<path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-3H5a2 2 0 0 0-2 2z"/>',
    ),
    "No files yet.",
    "Upload your first file to start organizing your personal file space.",
    `<button class="btn-primary" data-act="upload">Upload File</button>`,
  );
}

// ===============================
// ITEM MENUS
// ===============================
const iconSvg = (paths) =>
  `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${paths}</svg>`;
const ICONS = {
  open: iconSvg('<path d="M15 3h6v6M21 3l-9 9"/>'),
  preview: iconSvg(
    '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>',
  ),
  download: iconSvg(
    '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  ),
  rename: iconSvg(
    '<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  ),
  move: iconSvg(
    '<polyline points="5 9 2 12 5 15"/><polyline points="9 5 12 2 15 5"/><line x1="2" y1="12" x2="22" y2="12"/>',
  ),
  copy: iconSvg(
    '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  ),
  fav: iconSvg(
    '<polygon points="12 2 15 9 22 9 17 14 19 21 12 17 5 21 7 14 2 9 9 9 12 2"/>',
  ),
  share: iconSvg(
    '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.6" y1="13.5" x2="15.4" y2="17.5"/><line x1="8.6" y1="10.5" x2="15.4" y2="6.5"/>',
  ),
  details: iconSvg(
    '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  ),
  trash: iconSvg(
    '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-2 14a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2L5 6"/>',
  ),
  restore: iconSvg(
    '<polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/>',
  ),
  folder: iconSvg(
    '<path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-3H5a2 2 0 0 0-2 2z"/>',
  ),
};

function permanentDeleteItem(item) {
  confirmModal({
    title: `Delete "${item.name}" permanently?`,
    message: isFolder(item)
      ? "This folder and everything inside it will be erased from storage. This action cannot be undone."
      : "This action cannot be undone.",
    confirmText: "Delete Permanently",
    confirmClass: "btn-danger",
    onConfirm: async () => {
      await api(`/api/trash/${item.id}/permanent`, { method: "DELETE" });
      toast("Deleted permanently", "success");
      loadView();
    },
  });
}

function menuFor(item) {
  const folder = isFolder(item);
  if (State.view === "trash") {
    return [
      {
        label: "Restore",
        icon: ICONS.restore,
        action: async () => {
          await api(`/api/trash/${item.id}/restore`, { method: "POST" });
          toast("Item restored", "success");
          loadView();
        },
      },
      {
        label: "Delete Permanently",
        icon: ICONS.trash,
        danger: true,
        action: () => permanentDeleteItem(item),
      },
    ];
  }
  const favLabel = item.favorite ? "Remove from Favorites" : "Add to Favorites";
  const rename = {
    label: "Rename",
    icon: ICONS.rename,
    action: () =>
      promptModal({
        title: folder ? "Rename Folder" : "Rename File",
        label: "New name",
        value: item.name,
        confirmText: "Rename",
        onConfirm: (n) => renameItem(item, n),
      }),
  };
  const del = {
    label: "Delete",
    icon: ICONS.trash,
    danger: true,
    action: () =>
      confirmModal({
        title: `Delete "${item.name}"?`,
        message: folder
          ? "This folder and its contents will be moved to Trash."
          : "This file will be moved to Trash.",
        confirmText: "Move to Trash",
        confirmClass: "btn-danger",
        onConfirm: () => trashItem(item),
      }),
  };
  if (folder) {
    return [
      { label: "Open", icon: ICONS.open, action: () => openFolder(item.id) },
      {
        label: "Download as ZIP",
        icon: ICONS.download,
        action: () => downloadFolder(item.id),
      },
      rename,
      {
        label: "Move",
        icon: ICONS.move,
        action: () => showMoveModal([], [item.id], "move"),
      },
      {
        label: favLabel.replace("Add to Favorites", "Favorite"),
        icon: ICONS.fav,
        action: () => toggleFavorite(item),
      },
      { separator: true },
      {
        label: "Details",
        icon: ICONS.details,
        action: () => showFolderDetails(item),
      },
      del,
    ];
  }
  const items = [
    { label: "Open", icon: ICONS.open, action: () => previewFile(item.id) },
  ];
  if (item.previewKind)
    items.push({
      label: "Preview",
      icon: ICONS.preview,
      action: () => previewFile(item.id),
    });
  items.push(
    {
      label: "Download",
      icon: ICONS.download,
      action: () => downloadFile(item.id),
    },
    rename,
    {
      label: "Move",
      icon: ICONS.move,
      action: () => showMoveModal([item.id], [], "move"),
    },
    {
      label: "Copy",
      icon: ICONS.copy,
      action: () => showMoveModal([item.id], [], "copy"),
    },
    { label: favLabel, icon: ICONS.fav, action: () => toggleFavorite(item) },
    {
      label: "Create Share Link",
      icon: ICONS.share,
      action: () => showShareModal(item.id),
    },
    { separator: true },
    {
      label: "File Details",
      icon: ICONS.details,
      action: () => showFileDetails(item),
    },
    del,
  );
  return items;
}

// ===============================
// DETAILS / MOVE / SHARE MODALS
// ===============================
const detailRow = (label, value) =>
  `<div class="modal-detail-item"><div class="modal-detail-label">${label}</div><div class="modal-detail-value">${escapeHtml(value)}</div></div>`;

async function showFileDetails(f) {
  const d = await api(`/api/files/${f.id}/details`);
  const status =
    {
      ok: "Stored and verified",
      missing: "Missing from storage!",
      "size-mismatch": "Size differs from record!",
      unreachable: "Could not check",
      unknown: "Not checked",
    }[d.storageStatus] || d.storageStatus;
  showModal({
    title: "File Details",
    body: `<div class="details-head"><div class="file-card-icon ${fileIconClass(d)}">${fileIconLabel(d)}</div><div><strong class="wrap">${escapeHtml(d.name)}</strong><div class="muted-sm">${escapeHtml(CATEGORY_LABELS[d.category] || "File")}</div></div></div>
    <div class="modal-detail-grid">
      ${detailRow("Original filename", d.name)}
      ${detailRow("Category", CATEGORY_LABELS[d.category] || "Other")}
      ${detailRow("Extension", d.ext ? "." + d.ext : "none")}
      ${detailRow("MIME type", d.mime)}
      ${detailRow("Size", `${formatBytes(d.size)} (${d.size.toLocaleString()} bytes)`)}
      ${detailRow("Location", d.location)}
      ${detailRow("Uploaded", formatDateTime(d.createdAt))}
      ${detailRow("Modified", formatDateTime(d.updatedAt))}
      ${detailRow("Last accessed", formatDateTime(d.openedAt))}
      ${detailRow("Storage status", status)}
      ${detailRow("Active share links", String(d.activeShares))}
      ${detailRow("Checksum (SHA-256)", d.checksum || "Not recorded for older uploads")}
    </div>`,
    footer: `<button class="btn-ghost" data-modal-close>Close</button>`,
  });
}

async function showFolderDetails(f) {
  const d = await api(`/api/folders/${f.id}/details`);
  showModal({
    title: "Folder Details",
    body: `<div class="modal-detail-grid">
      ${detailRow("Name", d.name)}
      ${detailRow("Location", d.location)}
      ${detailRow("Files inside", String(d.fileCount))}
      ${detailRow("Subfolders", String(d.subfolders))}
      ${detailRow("Total size", formatBytes(d.totalSize))}
      ${detailRow("Created", formatDateTime(d.createdAt))}
      ${detailRow("Modified", formatDateTime(d.updatedAt))}
    </div>`,
    footer: `<button class="btn-ghost" data-modal-close>Close</button>`,
  });
}

async function showMoveModal(fileIds, folderIds, mode) {
  const verb = mode === "copy" ? "Copy" : "Move";
  const all = await api("/api/folders?all=true");
  // Build an indented tree, hiding the folders being moved (and their children).
  const byParent = new Map();
  for (const f of all) {
    if (!byParent.has(f.parentId)) byParent.set(f.parentId, []);
    byParent.get(f.parentId).push(f);
  }
  const rows = [
    `<button class="dropdown-item move-target" data-target="root">${ICONS.folder} Home</button>`,
  ];
  const walk = (parent, depth) => {
    for (const f of byParent.get(parent) || []) {
      if (folderIds.includes(f.id)) continue;
      rows.push(
        `<button class="dropdown-item move-target" data-target="${f.id}" style="padding-left:${12 + depth * 18}px">${ICONS.folder} ${escapeHtml(f.name)}</button>`,
      );
      walk(f.id, depth + 1);
    }
  };
  walk("root", 1);
  showModal({
    title: `${verb} to folder`,
    body: `<div class="move-tree">${rows.join("")}</div>`,
    footer: `<button class="btn-ghost" data-modal-close>Cancel</button>`,
    onMount: (root) => {
      root.querySelector(".move-tree").addEventListener("click", async (e) => {
        const btn = e.target.closest("[data-target]");
        if (!btn) return;
        closeModal(true);
        await safe(async () => {
          const r = await api("/api/bulk", {
            method: "POST",
            body: JSON.stringify({
              action: mode,
              files: fileIds,
              folders: folderIds,
              folderId: btn.dataset.target,
            }),
          });
          reportBulk(r, mode === "copy" ? "copied" : "moved");
          loadView();
        });
      });
    },
  });
}

function reportBulk(r, past) {
  if (r.failed?.length)
    toast(
      `${r.done} ${past}, ${r.failed.length} failed: ${r.failed[0].error}`,
      "error",
    );
  else toast(`${r.done} item${r.done === 1 ? "" : "s"} ${past}`, "success");
}

function shareUrl(token) {
  return `${window.location.origin}/s/${token}`;
}

function showShareModal(fileId) {
  showModal({
    title: "Create Share Link",
    body: `<div class="form-stack">
      <label><span class="modal-detail-label">Expires after</span>
        <select class="sort-select full" id="shareExpiry"><option value="1">1 hour</option><option value="6">6 hours</option><option value="24" selected>24 hours</option><option value="168">7 days</option></select></label>
      <label><span class="modal-detail-label">Permission</span>
        <select class="sort-select full" id="sharePermission"><option value="both" selected>View and download</option><option value="view">View only</option><option value="download">Download only</option></select></label>
      <label><span class="modal-detail-label">Password (optional)</span>
        <input class="modal-input" id="sharePassword" type="password" autocomplete="new-password" placeholder="No password" /></label>
      <label><span class="modal-detail-label">Download limit (optional)</span>
        <input class="modal-input" id="shareMax" type="number" min="1" placeholder="Unlimited" /></label>
      <p class="muted-sm">Anyone with the link can open it without logging in. "View" only works for file types the browser can display safely.</p>
    </div>`,
    footer: `<button class="btn-ghost" data-modal-close>Cancel</button><button class="btn-primary" data-act="create">Create Link</button>`,
    onMount: (root) => {
      root
        .querySelector('[data-act="create"]')
        .addEventListener("click", async () => {
          const body = {
            fileId,
            expiresInHours: parseInt($("#shareExpiry").value, 10),
            permission: $("#sharePermission").value,
            password: $("#sharePassword").value || undefined,
            maxDownloads: $("#shareMax").value
              ? parseInt($("#shareMax").value, 10)
              : undefined,
          };
          const link = await safe(() =>
            api("/api/share", { method: "POST", body: JSON.stringify(body) }),
          );
          if (!link) return;
          const url = shareUrl(link.token);
          showModal({
            title: "Share Link Created",
            body: `<input class="modal-input" value="${escapeHtml(url)}" readonly id="shareUrl" aria-label="Share link" />
            <p class="muted-sm" style="margin-top:10px">Expires ${formatDateTime(link.expires)}${link.hasPassword ? " · Password protected" : ""}${link.maxDownloads ? ` · ${link.maxDownloads} download limit` : ""}</p>`,
            footer: `<button class="btn-ghost" data-modal-close>Close</button><button class="btn-primary" data-act="copy">Copy Link</button>`,
            onMount: (r2) => {
              r2.querySelector('[data-act="copy"]').addEventListener(
                "click",
                () => copyText(url),
              );
              r2.querySelector("#shareUrl").select();
            },
          });
        });
    },
  });
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Link copied", "success");
  } catch {
    const el = $("#shareUrl");
    if (el) {
      el.select();
      toast("Press Ctrl+C to copy the selected link", "info");
    } else toast("Could not copy automatically", "error");
  }
}

// ===============================
// SHARED LINKS / STORAGE / ACTIVITY / SETTINGS / MORE
// ===============================
async function renderSharedLinks() {
  const links = await api("/api/share");
  $("#fileArea").innerHTML =
    `<h2 class="page-title">Shared Links</h2>` +
    (links.length
      ? links
          .map(
            (l) => `<div class="share-link-item ${l.expired ? "expired" : ""}">
        <div class="share-link-info">
          <div class="share-link-name">${escapeHtml(l.fileName)}</div>
          <div class="share-link-expiry">${l.expired ? "Expired" : "Expires " + formatDateTime(l.expires)} · ${{ both: "View & download", view: "View only", download: "Download only" }[l.permission]}${l.hasPassword ? " · Password" : ""} · ${l.downloads}${l.maxDownloads ? "/" + l.maxDownloads : ""} downloads · ${l.views} views</div>
        </div>
        <div class="share-link-actions">
          ${l.expired ? "" : `<button class="sel-btn" data-copy-link="${l.token}">Copy link</button>`}
          <button class="sel-btn" data-revoke="${l.id}">Revoke</button>
        </div></div>`,
          )
          .join("")
      : `<div class="empty-state"><h3>No shared links</h3><p>Create a share link from any file's menu.</p></div>`);
}

const GROUP_LABELS = {
  documents: "Documents",
  images: "Images",
  videos: "Videos",
  audio: "Audio",
  archives: "Archives",
  code: "Code",
  cad: "CAD / Engineering",
  other: "Other",
};
const GROUP_COLORS = {
  documents: "#4f7cff",
  images: "#34d399",
  videos: "#fbbf24",
  audio: "#a855f7",
  archives: "#94a3b8",
  code: "#2dd4bf",
  cad: "#f97316",
  other: "#64748b",
};

async function renderStorage() {
  const [data, largest] = await Promise.all([
    api("/api/storage"),
    api("/api/storage/largest-files?limit=8"),
  ]);
  const pct =
    data.limit > 0 ? Math.min(100, (data.used / data.limit) * 100) : 0;
  const keys = Object.keys(GROUP_LABELS);
  $("#fileArea").innerHTML = `
    <div class="settings-section">
      <h3>Storage Used</h3>
      <div class="storage-figure">${formatBytes(data.used)} <span>of ${formatBytes(data.limit)} · ${pct.toFixed(1)}% used</span></div>
      <div class="storage-bar" role="img" aria-label="Storage usage by category">
        ${keys
          .map((k) => {
            const w =
              data.limit > 0 ? (data.breakdown[k] / data.limit) * 100 : 0;
            return w > 0
              ? `<div class="storage-segment" style="width:${w}%;background:${GROUP_COLORS[k]}" title="${GROUP_LABELS[k]}: ${formatBytes(data.breakdown[k])}"></div>`
              : "";
          })
          .join("")}
      </div>
      <div class="storage-legend">${keys.map((k) => `<div class="storage-legend-item"><div class="storage-legend-dot" style="background:${GROUP_COLORS[k]}"></div>${GROUP_LABELS[k]}: ${formatBytes(data.breakdown[k])} (${data.counts[k]})</div>`).join("")}</div>
      <div class="storage-facts">
        <div><strong>${formatBytes(data.available)}</strong> available</div>
        <div><strong>${data.fileCount}</strong> files stored</div>
        <div><strong>${formatBytes(data.trashed)}</strong> in Trash</div>
      </div>
      <p class="muted-sm">The capacity shown is the limit configured for this vault (STORAGE_LIMIT), not your IDrive plan size.</p>
    </div>
    <div class="settings-section">
      <h3>Largest files</h3>
      ${largest.length ? largest.map((f) => `<div class="settings-row"><div><div class="settings-row-label wrap">${escapeHtml(f.name)}</div><div class="settings-row-desc">${escapeHtml(f.location || "")}</div></div><strong>${formatBytes(f.size)}</strong></div>`).join("") : '<p class="muted-sm">No files yet.</p>'}
    </div>
    <div class="settings-section">
      <h3>Integrity check</h3>
      <p class="muted-sm">Compares every file record in the database with the object stored in IDrive e2 (existence and size). It only reads; it never changes anything.</p>
      <button class="btn-primary" data-act="integrity" style="margin-top:12px">Run integrity check</button>
      <div id="integrityResult" class="muted-sm" style="margin-top:12px"></div>
    </div>`;
}

async function runIntegrityCheck() {
  const out = $("#integrityResult");
  out.textContent = "Checking…";
  let skip = 0,
    total = 0,
    checked = 0;
  const missing = [],
    mismatched = [],
    errors = [];
  while (skip !== null) {
    const r = await api(`/api/storage/check?skip=${skip}&limit=100`);
    total = r.total;
    checked += r.checked;
    missing.push(...r.missing);
    mismatched.push(...r.mismatched);
    errors.push(...r.errors);
    skip = r.next;
    out.textContent = `Checked ${checked} of ${total}…`;
  }
  const lines = [`Checked ${checked} file${checked === 1 ? "" : "s"}.`];
  if (!missing.length && !mismatched.length && !errors.length)
    lines.push("✅ Everything matches.");
  missing.forEach((f) => lines.push(`❌ Missing from storage: ${f.name}`));
  mismatched.forEach((f) =>
    lines.push(
      `⚠️ Size differs: ${f.name} (expected ${formatBytes(f.expected)}, found ${formatBytes(f.actual)})`,
    ),
  );
  errors.forEach((f) => lines.push(`⚠️ Could not check: ${f.name}`));
  out.textContent = lines.join("\n");
  out.style.whiteSpace = "pre-wrap";
}

const ACTION_FILTERS = [
  "uploaded",
  "downloaded",
  "opened",
  "created",
  "renamed",
  "moved",
  "copied",
  "moved to trash",
  "restored",
  "deleted",
  "shared",
  "replaced",
];
async function renderActivity(action = "", from = "", to = "") {
  const qs = new URLSearchParams({ limit: 100 });
  if (action) qs.set("action", action);
  if (from) qs.set("from", from);
  if (to) qs.set("to", to);
  const data = await api(`/api/activity?${qs}`);
  $("#fileArea").innerHTML = `
    <h2 class="page-title">Activity</h2>
    <div class="activity-filters">
      <select class="sort-select" id="actFilter" aria-label="Filter by action"><option value="">All actions</option>${ACTION_FILTERS.map((a) => `<option ${a === action ? "selected" : ""}>${a}</option>`).join("")}</select>
      <input type="date" class="sort-select" id="actFrom" value="${escapeHtml(from)}" aria-label="From date" />
      <input type="date" class="sort-select" id="actTo" value="${escapeHtml(to)}" aria-label="To date" />
    </div>
    ${data.length ? `<div class="activity-list">${data.map((a) => `<div class="activity-item"><div class="activity-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></div><div class="activity-text">You <strong>${escapeHtml(a.action)}</strong>: ${escapeHtml(a.name)}</div><div class="activity-time" title="${formatDateTime(a.ts)}">${formatTime(a.ts)}</div></div>`).join("")}</div>` : `<div class="empty-state"><h3>No activity yet</h3><p>Your actions will appear here.</p></div>`}`;
  const reload = () =>
    renderActivity(
      $("#actFilter").value,
      $("#actFrom").value,
      $("#actTo").value,
    );
  ["#actFilter", "#actFrom", "#actTo"].forEach((s) =>
    $(s).addEventListener("change", () => safe(reload)),
  );
}

function settingsRow(label, desc, control) {
  return `<div class="settings-row"><div><div class="settings-row-label">${label}</div>${desc ? `<div class="settings-row-desc">${desc}</div>` : ""}</div>${control}</div>`;
}

function renderSettings() {
  const theme = store.get("mv-theme", "dark");
  const accent = store.get("mv-accent", "blue");
  const conc = UploadQueue.maxConcurrent;
  const seg = (attr, cur, opts) =>
    `<div class="theme-options">${opts.map(([v, l]) => `<button class="theme-btn ${cur === v ? "active" : ""}" ${attr}="${v}">${l}</button>`).join("")}</div>`;
  $("#fileArea").innerHTML = `
    <h2 class="page-title">Settings</h2>
    <div class="settings-section"><h3>Appearance</h3>
      ${settingsRow(
        "Theme",
        "Dark, light, or follow your device",
        seg("data-theme-pref", theme, [
          ["dark", "Dark"],
          ["light", "Light"],
          ["system", "System"],
        ]),
      )}
      ${settingsRow(
        "Accent colour",
        "",
        `<div class="accent-options">${Object.entries(ACCENTS)
          .map(
            ([n, [c]]) =>
              `<button class="accent-btn ${accent === n ? "active" : ""}" data-accent="${n}" style="background:${c}" aria-label="${n} accent" title="${n}"></button>`,
          )
          .join("")}</div>`,
      )}
      ${settingsRow(
        "Compact view",
        "Tighter spacing",
        seg("data-compact", store.get("mv-compact", "off"), [
          ["off", "Off"],
          ["on", "On"],
        ]),
      )}
    </div>
    <div class="settings-section"><h3>Preferences</h3>
      ${settingsRow(
        "Default view",
        "Grid or list layout",
        seg("data-view-mode", State.viewMode, [
          ["grid", "Grid"],
          ["list", "List"],
        ]),
      )}
      ${settingsRow("Default sorting", "", `<select class="sort-select" id="defaultSort" aria-label="Default sorting"><option value="name-asc">Name A-Z</option><option value="name-desc">Name Z-A</option><option value="newest">Newest</option><option value="oldest">Oldest</option><option value="largest">Largest</option><option value="smallest">Smallest</option><option value="type">File type</option><option value="modified">Recently modified</option></select>`)}
      ${settingsRow(
        "Notifications",
        "Success toasts (errors always show)",
        seg("data-toasts", store.get("mv-toasts", "on"), [
          ["on", "On"],
          ["off", "Off"],
        ]),
      )}
    </div>
    <div class="settings-section"><h3>Uploads</h3>
      ${settingsRow("Simultaneous uploads", "How many files upload at once in this browser", `<select class="sort-select" id="concurrency" aria-label="Simultaneous uploads">${[1, 2, 3, 4, 5, 6].map((n) => `<option ${n === conc ? "selected" : ""}>${n}</option>`).join("")}</select>`)}
      ${settingsRow("Maximum file size", "Set by the server (MAX_FILE_SIZE)", `<strong>${formatBytes(State.config.maxFileSize)}</strong>`)}
      ${settingsRow("Storage limit", "Set by the server (STORAGE_LIMIT)", `<strong>${formatBytes(State.config.storageLimit)}</strong>`)}
    </div>
    <div class="settings-section"><h3>Session & security</h3>
      ${settingsRow("Session length", `${State.config.sessionHours || 24}-hour secure session, enforced by the server`, `<button class="btn-ghost" data-act="logout">Log out now</button>`)}
      ${settingsRow("Password", "Change VAULT_PASSWORD in your .env file or Render settings", "")}
      ${settingsRow("Sharing", "Create links from a file's menu; manage them in Shared Links", `<button class="btn-ghost" data-goto="shared">Open</button>`)}
    </div>
    <div class="settings-section"><h3>Backup</h3>
      ${settingsRow("Export metadata", "Download a JSON backup of your file/folder records and activity (not the files themselves)", `<button class="btn-ghost" data-act="export">Download</button>`)}
    </div>
    <div class="settings-section"><h3>Keyboard shortcuts</h3>
      <div class="shortcuts"><kbd>Ctrl</kbd>+<kbd>K</kbd> Search · <kbd>Ctrl</kbd>+<kbd>U</kbd> Upload · <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>N</kbd> New folder · <kbd>Delete</kbd> Move selection to Trash · <kbd>Esc</kbd> Close dialog/menu · Ctrl/Shift-click to multi-select</div>
    </div>
    <div class="settings-section"><h3>About</h3>
      ${settingsRow("MyVault", "Your Personal File Space", "<span>v2.0</span>")}
      ${settingsRow("Developer", "", `<a href="https://sanchitbuilds.vercel.app/" target="_blank" rel="noopener noreferrer">SanchitBuilds.com</a>`)}
    </div>`;
  $("#defaultSort").value = State.sortBy;
}

function renderMore() {
  $("#fileArea").innerHTML = `
    <div class="settings-section"><h3>Quick actions</h3>
      ${settingsRow("Upload files", "", '<button class="btn-primary" data-act="upload">Upload</button>')}
      ${settingsRow("New folder", "", '<button class="btn-primary" data-act="new-folder">New Folder</button>')}
    </div>
    <div class="settings-section"><h3>Go to</h3>
      ${[
        "shared:Shared Links",
        "trash:Trash",
        "storage:Storage",
        "activity:Activity",
        "settings:Settings",
      ]
        .map((s) => {
          const [v, l] = s.split(":");
          return settingsRow(
            l,
            "",
            `<button class="btn-ghost" data-goto="${v}">Open</button>`,
          );
        })
        .join("")}
      ${settingsRow("Log out", "", '<button class="btn-ghost" data-act="logout">Logout</button>')}
    </div>
    <div class="app-footer-inline">© 2026 MyVault. All rights reserved. · Made with ❤️ by <a href="https://sanchitbuilds.vercel.app/" target="_blank" rel="noopener noreferrer">SanchitBuilds.com</a></div>`;
}

async function loadStats() {
  try {
    const d = await api("/api/stats");
    const card = (icon, label, value) =>
      `<div class="stat-card"><div class="stat-icon">${icon}</div><div class="stat-label">${label}</div><div class="stat-value">${value}</div></div>`;
    const sv = (p) =>
      `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">${p}</svg>`;
    $("#statsBar").innerHTML =
      card(
        sv(
          '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
        ),
        "Files",
        d.files,
      ) +
      card(
        sv(
          '<path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-3H5a2 2 0 0 0-2 2z"/>',
        ),
        "Folders",
        d.folders,
      ) +
      card(
        sv(
          '<polygon points="12 2 15 9 22 9 17 14 19 21 12 17 5 21 7 14 2 9 9 9 12 2"/>',
        ),
        "Favorites",
        d.favorites,
      ) +
      card(
        sv(
          '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/>',
        ),
        "Storage",
        `${formatBytes(d.storage)}`,
      ) +
      card(
        sv(
          '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/>',
        ),
        "Uploaded this week",
        d.recent,
      );
  } catch {}
}

// ===============================
// SELECTION & BULK
// ===============================
function selectedSplit() {
  const files = [],
    folders = [];
  for (const id of State.selectedIds) {
    if (State.folders.some((f) => f.id === id)) folders.push(id);
    else files.push(id);
  }
  return { files, folders };
}

function setSelected(id, on) {
  if (on) State.selectedIds.add(id);
  else State.selectedIds.delete(id);
}

function handleSelectClick(id, e) {
  if (e.shiftKey && State.lastSelectedId && State.displayOrder) {
    const a = State.displayOrder.indexOf(State.lastSelectedId);
    const b = State.displayOrder.indexOf(id);
    if (a >= 0 && b >= 0)
      State.displayOrder
        .slice(Math.min(a, b), Math.max(a, b) + 1)
        .forEach((x) => State.selectedIds.add(x));
  } else {
    setSelected(id, !State.selectedIds.has(id));
  }
  State.lastSelectedId = id;
  updateSelectionBar();
  renderFiles();
}

function updateSelectionBar() {
  const bar = $("#selectionBar");
  const n = State.selectedIds.size;
  bar.classList.toggle("hidden", n === 0);
  $("#selectionCount").textContent = `${n} selected`;
  const inTrash = State.view === "trash";
  bar.querySelectorAll("[data-sel-action]").forEach((b) => {
    const a = b.dataset.selAction;
    b.classList.toggle(
      "hidden",
      inTrash && !["all", "clear", "restore", "delete"].includes(a),
    );
    if (a === "restore") b.classList.toggle("hidden", !inTrash);
  });
  const del = bar.querySelector('[data-sel-action="delete"]');
  if (del) del.textContent = inTrash ? "Delete permanently" : "Delete";
}

async function bulkAction(action) {
  const { files, folders } = selectedSplit();
  const total = files.length + folders.length;
  if (action === "all") {
    State.displayOrder.forEach((id) => State.selectedIds.add(id));
    updateSelectionBar();
    return renderFiles();
  }
  if (action === "clear") {
    State.selectedIds.clear();
    updateSelectionBar();
    return renderFiles();
  }
  if (!total) return;
  if (action === "download") {
    const form = document.createElement("form");
    form.method = "POST";
    form.action = "/api/download-zip";
    for (const [k, v] of [
      ["_csrf", State.csrf],
      ["files", JSON.stringify(files)],
      ["folders", JSON.stringify(folders)],
    ]) {
      const i = document.createElement("input");
      i.type = "hidden";
      i.name = k;
      i.value = v;
      form.appendChild(i);
    }
    document.body.appendChild(form);
    form.submit();
    form.remove();
    return toast("Preparing ZIP download…", "info");
  }
  if (action === "move") return showMoveModal(files, folders, "move");
  if (action === "copy") {
    if (folders.length)
      return toast("Folders can't be copied yet — select files only.", "error");
    return showMoveModal(files, folders, "copy");
  }
  if (action === "favorite") {
    const items = [...State.files, ...State.folders].filter((x) =>
      State.selectedIds.has(x.id),
    );
    const value = !items.every((x) => x.favorite);
    const r = await api("/api/bulk", {
      method: "POST",
      body: JSON.stringify({ action: "favorite", files, folders, value }),
    });
    reportBulk(r, "updated");
    return loadView();
  }
  if (action === "restore") {
    let ok = 0;
    for (const id of State.selectedIds)
      await safe(async () => {
        await api(`/api/trash/${id}/restore`, { method: "POST" });
        ok++;
      });
    toast(`${ok} item${ok === 1 ? "" : "s"} restored`, "success");
    return loadView();
  }
  if (action === "delete") {
    const perm = State.view === "trash";
    confirmModal({
      title: `${perm ? "Permanently delete" : "Delete"} ${total} item${total === 1 ? "" : "s"}?`,
      message: perm
        ? "This action cannot be undone."
        : "These items will be moved to Trash.",
      confirmText: perm ? "Delete Permanently" : "Move to Trash",
      confirmClass: "btn-danger",
      onConfirm: async () => {
        if (perm) {
          let ok = 0,
            bad = 0;
          for (const id of State.selectedIds) {
            try {
              await api(`/api/trash/${id}/permanent`, { method: "DELETE" });
              ok++;
            } catch {
              bad++;
            }
          }
          toast(
            bad ? `${ok} deleted, ${bad} failed` : `${ok} deleted permanently`,
            bad ? "error" : "success",
          );
        } else {
          reportBulk(
            await api("/api/bulk", {
              method: "POST",
              body: JSON.stringify({ action: "trash", files, folders }),
            }),
            "moved to Trash",
          );
        }
        loadView();
      },
    });
  }
}

// ===============================
// EVENT WIRING
// ===============================
function newFolderPrompt() {
  promptModal({
    title: "New Folder",
    label: "Folder name",
    value: "New Folder",
    confirmText: "Create",
    onConfirm: createFolder,
  });
}

function setupDelegatedEvents() {
  document.addEventListener("click", (e) => {
    const t = e.target;
    const nav = t.closest("[data-nav]");
    if (nav) return navigateTo(parseInt(nav.dataset.nav, 10));
    const act = t.closest("[data-act]")?.dataset.act;
    if (act === "upload") return $("#fileInput").click();
    if (act === "new-folder") return newFolderPrompt();
    if (act === "logout") return logout();
    if (act === "retry-load") return loadView();
    if (act === "load-more") return safe(loadMore);
    if (act === "empty-trash")
      return confirmModal({
        title: "Empty Trash?",
        message:
          "Everything in Trash will be permanently deleted from storage. This action cannot be undone.",
        confirmText: "Empty Trash",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api("/api/trash", { method: "DELETE" });
          toast("Trash emptied", "success");
          loadView();
        },
      });
    if (act === "integrity") return safe(runIntegrityCheck);
    if (act === "export") {
      window.location.href = "/api/export/metadata";
      return;
    }
    const goto = t.closest("[data-goto]");
    if (goto) return goHome(goto.dataset.goto);
    const copyBtn = t.closest("[data-copy-link]");
    if (copyBtn) return copyText(shareUrl(copyBtn.dataset.copyLink));
    const rev = t.closest("[data-revoke]");
    if (rev)
      return confirmModal({
        title: "Revoke this link?",
        message: "People with the link will no longer be able to open it.",
        confirmText: "Revoke",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/share/${rev.dataset.revoke}`, { method: "DELETE" });
          toast("Link revoked", "success");
          loadView();
        },
      });

    // settings controls
    const tp = t.closest("[data-theme-pref]");
    if (tp) return applyTheme(tp.dataset.themePref);
    const ac = t.closest("[data-accent]");
    if (ac) {
      applyAccent(ac.dataset.accent);
      return renderSettings();
    }
    const cp = t.closest("[data-compact]");
    if (cp) {
      applyCompact(cp.dataset.compact === "on");
      return renderSettings();
    }
    const vm = t.closest("[data-view-mode]");
    if (vm) {
      setViewMode(vm.dataset.viewMode);
      return renderSettings();
    }
    const tg = t.closest("[data-toasts]");
    if (tg) {
      store.set("mv-toasts", tg.dataset.toasts);
      return renderSettings();
    }

    // selection bar
    const sel = t.closest("[data-sel-action]");
    if (sel) return safe(() => bulkAction(sel.dataset.selAction));

    // file/folder interactions
    const menuBtn = t.closest("[data-menu]");
    if (menuBtn) {
      e.stopPropagation();
      const item = findItem(menuBtn.dataset.menu);
      if (!item) return;
      const r = menuBtn.getBoundingClientRect();
      return showContextMenu(
        { preventDefault() {}, clientX: r.left, clientY: r.bottom },
        menuFor(item),
      );
    }
    const cb = t.closest("[data-select]");
    if (cb) {
      e.preventDefault();
      return handleSelectClick(cb.dataset.select, e);
    }
    const card = t.closest(".file-card, .file-row");
    if (card && !card.classList.contains("file-row-header")) {
      const id = card.dataset.id;
      if (e.ctrlKey || e.metaKey || e.shiftKey || State.selectedIds.size > 0)
        return handleSelectClick(id, e);
      const item = findItem(id);
      if (!item) return;
      if (State.view === "trash") return;
      if (isFolder(item)) return safe(() => openFolder(id));
      return safe(() => previewFile(id));
    }
  });

  document.addEventListener("contextmenu", (e) => {
    const card = e.target.closest(".file-card, .file-row");
    if (!card || !card.dataset.id) return;
    const item = findItem(card.dataset.id);
    if (item) showContextMenu(e, menuFor(item));
  });

  document.addEventListener("keydown", (e) => {
    if (
      e.key === "Enter" &&
      e.target.matches?.(".file-card, .file-row") &&
      e.target.dataset.id
    ) {
      const item = findItem(e.target.dataset.id);
      if (item && State.view !== "trash")
        isFolder(item)
          ? safe(() => openFolder(item.id))
          : safe(() => previewFile(item.id));
    }
  });

  document.addEventListener("change", (e) => {
    if (e.target.id === "defaultSort") {
      State.sortBy = e.target.value;
      store.set("mv-sort", State.sortBy);
      $("#sortSelect").value = State.sortBy;
      renderSettings();
    }
    if (e.target.id === "concurrency") {
      UploadQueue.maxConcurrent = parseInt(e.target.value, 10);
      store.set("mv-concurrency", e.target.value);
    }
  });

  // Hide thumbnails that fail to load (CSP-safe replacement for inline onerror).
  document.addEventListener(
    "error",
    (e) => {
      if (
        e.target.tagName === "IMG" &&
        e.target.classList.contains("file-card-thumb")
      ) {
        const div = document.createElement("div");
        div.className = "file-card-icon icon-other";
        div.textContent = "IMG";
        e.target.replaceWith(div);
      } else if (
        e.target.tagName === "IMG" &&
        e.target.classList.contains("file-row-thumb")
      )
        e.target.style.display = "none";
    },
    true,
  );
}

function setViewMode(mode) {
  State.viewMode = mode;
  store.set("mv-view", mode);
  $("#gridViewBtn").classList.toggle("active", mode === "grid");
  $("#listViewBtn").classList.toggle("active", mode === "list");
  $("#gridViewBtn").setAttribute("aria-pressed", mode === "grid");
  $("#listViewBtn").setAttribute("aria-pressed", mode === "list");
  if (["files", "search", "recent", "favorites", "trash"].includes(State.view))
    renderFiles();
}

function setupNav() {
  $$(".nav-item[data-view]").forEach((btn) =>
    btn.addEventListener("click", () => goHome(btn.dataset.view)),
  );
  $("#logoutBtn").addEventListener("click", logout);
  $("#userMenuLogout").addEventListener("click", logout);
  $("#userMenuBtn").addEventListener("click", (e) => {
    e.stopPropagation();
    $("#userMenuDropdown").classList.toggle("hidden");
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest("#userMenu"))
      $("#userMenuDropdown").classList.add("hidden");
  });
  $("#sessionIndicator").addEventListener("click", () => goHome("settings"));
  $("#newFolderBtn").addEventListener("click", newFolderPrompt);
  $("#gridViewBtn").addEventListener("click", () => setViewMode("grid"));
  $("#listViewBtn").addEventListener("click", () => setViewMode("list"));
  setViewMode(State.viewMode);

  $("#sortSelect").value = State.sortBy;
  $("#sortSelect").addEventListener("change", (e) => {
    State.sortBy = e.target.value;
    store.set("mv-sort", State.sortBy);
    if (State.view === "files") loadView();
    else renderFiles();
  });

  $$(".filter-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      State.filter = btn.dataset.filter;
      if (State.view === "files" || State.view === "search") loadView();
      else renderFiles();
    }),
  );

  $("#menuToggle").addEventListener("click", () => {
    $("#sidebar").classList.add("open");
    $("#sidebarOverlay").classList.add("show");
  });
  $("#sidebarOverlay").addEventListener("click", closeSidebar);
  $$(".mnav-item").forEach((btn) =>
    btn.addEventListener("click", () => {
      if (btn.dataset.view === "search") {
        $("#searchInput").focus();
        return;
      }
      goHome(btn.dataset.view);
    }),
  );
}

function setupKeyboard() {
  document.addEventListener("keydown", (e) => {
    if ($("#app").classList.contains("hidden")) return;
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName);
    if (e.key === "Escape") {
      if (typing && !$("#modalRoot").innerHTML) e.target.blur();
      closeModal();
      closeContextMenu();
      return;
    }
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === "k") {
      e.preventDefault();
      $("#searchInput").focus();
      return;
    }
    if (typing) return;
    if (mod && e.key.toLowerCase() === "u") {
      e.preventDefault();
      $("#fileInput").click();
    } else if (mod && e.shiftKey && e.key.toLowerCase() === "n") {
      e.preventDefault();
      newFolderPrompt();
    } else if (
      e.key === "Delete" &&
      State.selectedIds.size > 0 &&
      !$("#modalRoot").innerHTML
    )
      safe(() => bulkAction("delete"));
    else if (
      mod &&
      e.key.toLowerCase() === "a" &&
      ["files", "search", "recent", "favorites", "trash"].includes(State.view)
    ) {
      e.preventDefault();
      safe(() => bulkAction("all"));
    }
  });
}

// ===============================
// INIT
// ===============================
async function init() {
  setupTheme();
  setupUpload();
  setupSearch();
  setupNav();
  setupKeyboard();
  setupDelegatedEvents();

  $("#loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("#loginBtn");
    const err = $("#loginError");
    const password = $("#passwordInput").value;
    if (!password) return;
    btn.classList.add("loading");
    btn.disabled = true;
    err.hidden = true;
    try {
      await login(password);
      await showApp();
    } catch (ex) {
      err.textContent =
        ex.code === "BAD_PASSWORD" ? "Incorrect password" : friendlyError(ex);
      err.hidden = false;
      $("#passwordInput").select();
    } finally {
      btn.classList.remove("loading");
      btn.disabled = false;
    }
  });

  $("#togglePassword").addEventListener("click", () => {
    const input = $("#passwordInput");
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $("#togglePassword").setAttribute(
      "aria-label",
      show ? "Hide password" : "Show password",
    );
  });

  if (!(await checkSession())) showLogin();
}

document.addEventListener("DOMContentLoaded", init);
