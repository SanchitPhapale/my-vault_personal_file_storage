// ============================================================
// MyVault — Your Personal File Space
// server.js — Express backend
//
//   Browser  ->  Express (auth, validation)  ->  IDrive e2 (file contents)
//                                            ->  MongoDB Atlas (metadata)
//
// File contents live ONLY in IDrive e2. Metadata, sessions, shares and
// activity live ONLY in MongoDB. Nothing permanent is kept on local disk.
// ============================================================
"use strict";

require("dotenv").config();
const dns = require("dns");
// Use Google DNS for local development
if (process.env.NODE_ENV !== "production") {
  dns.setServers(["8.8.8.8", "8.8.4.4"]);
}

const express = require("express");
const multer = require("multer");
const cookieParser = require("cookie-parser");
const archiver = require("archiver");
const { MongoClient } = require("mongodb");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const fsp = require("fs/promises");
const os = require("os");
const storage = require("./idrive");

// ============================================================
// CONFIGURATION
// ============================================================
const IS_PROD = process.env.NODE_ENV === "production";
const PORT = parseInt(process.env.PORT || "3000", 10);
const DEFAULT_PASSWORD = "1234567890";
// VITE_VAULT_PASSWORD is the name the older .env.example used; still honoured.
const VAULT_PASSWORD =
  process.env.VAULT_PASSWORD ||
  process.env.VITE_VAULT_PASSWORD ||
  DEFAULT_PASSWORD;
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const SESSION_HOURS = Math.min(
  Math.max(parseFloat(process.env.SESSION_DURATION_HOURS || "24") || 24, 0.05),
  24 * 30,
);
const SESSION_MS = SESSION_HOURS * 3600 * 1000;
const STORAGE_LIMIT = parseInt(process.env.STORAGE_LIMIT || "10737418240", 10);
const MAX_FILE_SIZE = parseInt(process.env.MAX_FILE_SIZE || "524288000", 10);
const MAX_CONCURRENT_UPLOADS = parseInt(
  process.env.MAX_CONCURRENT_UPLOADS || "3",
  10,
);
const MONGODB_URI = process.env.MONGODB_URI || "";
const COOKIE_NAME = "mv_session";
const UPLOAD_TMP = path.join(os.tmpdir(), "myvault-uploads");
const TEXT_PREVIEW_BYTES = 2 * 1024 * 1024;
const LEGACY_META_KEY = "metadata/meta.json";
const LEGACY_ACTIVITY_KEY = "metadata/activity.json";

// ============================================================
// <<PURE-HELPERS-START>>  (no I/O below this line until the END marker;
// tests/test-helpers.js loads this block on its own)
// ============================================================

class HttpError extends Error {
  constructor(status, message, code, extra) {
    super(message);
    this.status = status;
    this.code = code || "ERROR";
    this.extra = extra || null;
  }
}

const newId = () => crypto.randomBytes(16).toString("hex");
const isId = (v) => typeof v === "string" && /^[a-zA-Z0-9_-]{6,64}$/.test(v);
const str = (v) => (typeof v === "string" ? v : "");
const sha256Hex = (s) => crypto.createHash("sha256").update(s).digest("hex");
const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const escapeHtml = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );

// ---------- file type tables (examples are NOT an upload whitelist) ----------
const CATEGORY_EXTS = {
  pdf: "pdf",
  documents: "doc docx docm dot dotx odt rtf txt epub mobi md tex pages wpd",
  presentations: "ppt pptx pptm pps ppsx pot odp key",
  spreadsheets: "xls xlsx xlsm xlsb ods csv tsv numbers",
  images:
    "jpg jpeg png gif webp svg bmp tiff tif heic heif avif ico raw cr2 nef arw dng psd ai eps ps indd cdr xcf hdr exr",
  videos:
    "mp4 mkv mov avi wmv flv webm m4v mpeg mpg 3gp ts mts m2ts vob ogv asf",
  audio: "mp3 wav aac m4a flac ogg opus wma aiff ape amr midi mid",
  archives: "zip rar 7z tar gz tgz bz2 xz z iso cab dmg jar war apk aab",
  code: "js mjs cjs html htm css scss sass less ts jsx tsx json yaml yml xml php py java c h cpp hpp cs vb go rs swift kt kotlin dart rb ruby pl perl r sql sh bat cmd ps1 bash zsh lua scala groovy clj ex exs elm hs haskell sol v vhd vhdl verilog asm s make mk dockerfile makefile toml ini conf env properties lock gradle ipynb",
  cad: "dwg dxf dwf dwt step stp iges igs sat sab sldprt sldasm sldmt sldldr prt drw neu x_t x_b catpart catproduct catdrawing ipt iam idw f3d f3z rvt rfa ifc 3dm",
  models3d: "stl obj fbx 3ds gltf glb ply amf 3mf skp blend max ma mb",
  database:
    "db sqlite sqlite3 mdb accdb bak dmp bson parquet avro orc log dump backup snapshot",
  fonts: "ttf otf woff woff2 eot",
  system: "dat bin dll exe msi sys img vhdx qcow2 vmdk vmx ovf ova reg config",
  certificates: "pem crt cer der p7b p7c pfx p12 pub asc",
};
const EXT_TO_CATEGORY = {};
for (const [cat, list] of Object.entries(CATEGORY_EXTS)) {
  for (const e of list.split(" "))
    if (!(e in EXT_TO_CATEGORY)) EXT_TO_CATEGORY[e] = cat;
}
const CATEGORY_TO_GROUP = {
  pdf: "documents",
  documents: "documents",
  presentations: "documents",
  spreadsheets: "documents",
  images: "images",
  videos: "videos",
  audio: "audio",
  archives: "archives",
  code: "code",
  cad: "cad",
  models3d: "cad",
};
const FILTER_GROUPS = [
  "documents",
  "pdf",
  "images",
  "videos",
  "audio",
  "archives",
  "code",
  "cad",
  "other",
];

/** Extension without dot, lowercase, safe characters only. */
function extOf(name) {
  const n = String(name || "");
  const i = n.lastIndexOf(".");
  if (i < 0 || i === n.length - 1) return "";
  return n
    .slice(i + 1)
    .toLowerCase()
    .replace(/[^a-z0-9_+-]/g, "")
    .slice(0, 20);
}

/** Make a user-supplied name safe: no path separators, control or bidi chars. */
function cleanName(raw) {
  let s = String(raw ?? "").normalize("NFC");
  s = s.replace(
    /[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g,
    "",
  );
  s = s.replace(/[\\/]+/g, "_").trim();
  if (/^\.+$/.test(s)) s = "";
  if (s.length > 255) {
    const e = s.lastIndexOf(".");
    const tail = e > 0 && s.length - e <= 20 ? s.slice(e) : "";
    s = s.slice(0, 255 - tail.length) + tail;
  }
  return s;
}

/** multer decodes multipart filenames as latin1; repair UTF-8 names. */
function fixLatin1(s) {
  if (!/^[\u0000-\u00ff]*$/.test(s) || !/[\u0080-\u00ff]/.test(s)) return s;
  const u = Buffer.from(s, "latin1").toString("utf8");
  return u.includes("\ufffd") ? s : u;
}

/**
 * Classify a file. `head` (first bytes) resolves ambiguous extensions:
 * .ts = TypeScript or MPEG transport stream; .key = private key or Keynote.
 */
function classify(ext, name, head) {
  let e = ext;
  if (!e) {
    const lower = String(name || "").toLowerCase();
    if (lower === "dockerfile" || lower === "makefile") e = lower;
  }
  if (e === "ts")
    return catInfo(
      head && head.length > 188 && head[0] === 0x47 && head[188] === 0x47
        ? "videos"
        : "code",
    );
  if (e === "key")
    return catInfo(
      head && head.slice(0, 11).toString("latin1") === "-----BEGIN "
        ? "certificates"
        : "presentations",
    );
  return catInfo(EXT_TO_CATEGORY[e] || "other");
}
function catInfo(category) {
  return { category, group: CATEGORY_TO_GROUP[category] || "other" };
}

const EXT_MIME = {
  pdf: "application/pdf",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  bmp: "image/bmp",
  avif: "image/avif",
  ico: "image/x-icon",
  svg: "image/svg+xml",
  mp4: "video/mp4",
  m4v: "video/mp4",
  webm: "video/webm",
  ogv: "video/ogg",
  mov: "video/quicktime",
  mkv: "video/x-matroska",
  mp3: "audio/mpeg",
  wav: "audio/wav",
  ogg: "audio/ogg",
  opus: "audio/ogg",
  m4a: "audio/mp4",
  aac: "audio/aac",
  flac: "audio/flac",
  txt: "text/plain",
  md: "text/markdown",
  csv: "text/csv",
  tsv: "text/tab-separated-values",
  json: "application/json",
  xml: "application/xml",
  html: "text/html",
  htm: "text/html",
  css: "text/css",
  js: "text/javascript",
  zip: "application/zip",
  gz: "application/gzip",
  tar: "application/x-tar",
  "7z": "application/x-7z-compressed",
  rar: "application/vnd.rar",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  ttf: "font/ttf",
  otf: "font/otf",
  woff: "font/woff",
  woff2: "font/woff2",
};

/** Identify well-known formats from their first bytes (never trusts the client). */
function sniffMime(buf) {
  if (!buf || buf.length < 4) return null;
  const b = buf;
  const ascii = (a, z) => b.slice(a, z).toString("latin1");
  if (ascii(0, 5) === "%PDF-") return "application/pdf";
  if (b[0] === 0x89 && ascii(1, 4) === "PNG") return "image/png";
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (ascii(0, 4) === "GIF8") return "image/gif";
  if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP") return "image/webp";
  if (
    ascii(0, 2) === "BM" &&
    b.length > 14 &&
    b[6] === 0 &&
    b[7] === 0 &&
    b[8] === 0 &&
    b[9] === 0
  )
    return "image/bmp";
  if (ascii(4, 8) === "ftyp") {
    const brand = ascii(8, 12);
    if (brand.startsWith("qt")) return "video/quicktime";
    if (/^(heic|heix|hevc|mif1|msf1)$/.test(brand)) return "image/heic";
    if (brand === "avif") return "image/avif";
    if (brand === "M4A ") return "audio/mp4";
    return "video/mp4";
  }
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3)
    return "video/webm";
  if (ascii(0, 3) === "ID3" || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0))
    return "audio/mpeg";
  if (ascii(0, 4) === "OggS") return "audio/ogg";
  if (ascii(0, 4) === "fLaC") return "audio/flac";
  if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WAVE") return "audio/wav";
  if (ascii(0, 2) === "PK" && (b[2] === 3 || b[2] === 5))
    return "application/zip";
  if (ascii(0, 6) === "7z\xbc\xaf\x27\x1c")
    return "application/x-7z-compressed";
  if (ascii(0, 4) === "Rar!") return "application/vnd.rar";
  if (b[0] === 0x1f && b[1] === 0x8b) return "application/gzip";
  if (ascii(0, 15) === "SQLite format 3") return "application/vnd.sqlite3";
  if (ascii(0, 2) === "MZ")
    return "application/vnd.microsoft.portable-executable";
  if (b[0] === 0x7f && ascii(1, 4) === "ELF") return "application/x-elf";
  return null;
}

const MIME_RE =
  /^[a-z0-9][a-z0-9!#$&^_.+-]{0,60}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,100}$/i;
/** Decide the stored MIME type: content signature > extension > sanitized client hint. */
function decideMime(ext, head, clientMime) {
  const sniffed = sniffMime(head);
  // .docx/.xlsx/.apk/... are ZIP containers: keep the more specific extension type.
  if (sniffed && !(sniffed === "application/zip" && EXT_MIME[ext]))
    return sniffed;
  if (ext === "ts")
    return head && head.length > 188 && head[0] === 0x47 && head[188] === 0x47
      ? "video/mp2t"
      : "text/plain";
  if (EXT_MIME[ext]) return EXT_MIME[ext];
  const c = String(clientMime || "")
    .toLowerCase()
    .split(";")[0]
    .trim();
  if (MIME_RE.test(c) && !/html|xml|javascript|svg/.test(c)) return c;
  return "application/octet-stream";
}

const IMAGE_PREVIEW = new Set([
  "png",
  "jpg",
  "jpeg",
  "gif",
  "webp",
  "bmp",
  "avif",
  "ico",
]);
const VIDEO_PREVIEW = new Set(["mp4", "m4v", "webm", "ogv", "mov"]);
const AUDIO_PREVIEW = new Set([
  "mp3",
  "wav",
  "ogg",
  "opus",
  "m4a",
  "aac",
  "flac",
]);
const TEXT_PREVIEW = new Set(
  (
    CATEGORY_EXTS.code + " txt md csv tsv log tex rtf ipynb conf config reg"
  ).split(/\s+/),
);
const BINARY_NEVER_TEXT = new Set(["ts"]); // ts handled as text unless sniffed video

/**
 * What can the browser safely show inline for this file?
 * Derived from the extension only — the response type is then fixed by the
 * server, so a mislabeled file cannot be made to run as a page.
 */
function previewKindFor(ext, mime) {
  if (IMAGE_PREVIEW.has(ext)) return "image";
  if (ext === "svg") return "svg";
  if (ext === "pdf") return "pdf";
  if (VIDEO_PREVIEW.has(ext) && !(ext === "ts")) return "video";
  if (AUDIO_PREVIEW.has(ext)) return "audio";
  if (
    TEXT_PREVIEW.has(ext) &&
    !(BINARY_NEVER_TEXT.has(ext) && /^video\//.test(mime || ""))
  )
    return "text";
  return null;
}
function previewContentType(kind, ext) {
  if (kind === "text") return "text/plain; charset=utf-8";
  if (kind === "pdf") return "application/pdf";
  return EXT_MIME[ext] || "application/octet-stream";
}

/** Content-Disposition value safe against header injection, with UTF-8 name. */
function contentDisposition(type, filename) {
  const clean = cleanName(filename) || "download";
  const ascii = clean.replace(/[^\x20-\x7e]/g, "_").replace(/["\\;%]/g, "_");
  const utf8 = encodeURIComponent(clean).replace(
    /['()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
  );
  return `${type}; filename="${ascii}"; filename*=UTF-8''${utf8}`;
}

/** Split "report.final.pdf" into ["report.final", ".pdf"] for "(1)" suffixes. */
function splitName(name) {
  const i = name.lastIndexOf(".");
  if (i <= 0) return [name, ""];
  return [name.slice(0, i), name.slice(i)];
}

/** Folder id chain from the root, e.g. ["Home","College","Notes"]. */
function pathNames(id, map) {
  const parts = [];
  const seen = new Set();
  let cur = id;
  while (cur && cur !== "root" && map.has(cur) && !seen.has(cur)) {
    seen.add(cur);
    const f = map.get(cur);
    parts.unshift(f.name);
    cur = f.parentId;
  }
  return ["Home", ...parts].join(" / ");
}

/** All folder ids below `rootId` (not including it). */
function descendantIds(rootId, folders) {
  const children = new Map();
  for (const f of folders) {
    if (!children.has(f.parentId)) children.set(f.parentId, []);
    children.get(f.parentId).push(f.id);
  }
  const out = [];
  const stack = [rootId];
  const seen = new Set([rootId]);
  while (stack.length) {
    for (const c of children.get(stack.pop()) || []) {
      if (seen.has(c)) continue;
      seen.add(c);
      out.push(c);
      stack.push(c);
    }
  }
  return out;
}

/** True when `targetId` is `folderId` itself or inside it. */
function isInsideOrSame(targetId, folderId, map) {
  const seen = new Set();
  let cur = targetId;
  while (cur && cur !== "root" && !seen.has(cur)) {
    if (cur === folderId) return true;
    seen.add(cur);
    cur = map.get(cur)?.parentId;
  }
  return false;
}

function formatBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), u.length - 1);
  return `${parseFloat((n / 1024 ** i).toFixed(1))} ${u[i]}`;
}

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 32);
  return `${salt.toString("hex")}:${hash.toString("hex")}`;
}
function verifyPassword(pw, stored) {
  if (!stored || typeof pw !== "string") return false;
  const [saltHex, hashHex] = String(stored).split(":");
  if (!saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, "hex");
  const actual = crypto.scryptSync(
    pw,
    Buffer.from(saltHex, "hex"),
    expected.length,
  );
  return crypto.timingSafeEqual(actual, expected);
}
// <<PURE-HELPERS-END>>

// ============================================================
// STARTUP WARNINGS
// ============================================================
if (!process.env.SESSION_SECRET)
  console.warn(
    "⚠️  SESSION_SECRET is not set. A temporary one is used, so everyone is logged out on every restart. Set it in .env / Render.",
  );
if (VAULT_PASSWORD === DEFAULT_PASSWORD)
  console.warn(
    `⚠️  The vault password is the default "${DEFAULT_PASSWORD}". Set VAULT_PASSWORD to a strong private password${IS_PROD ? " BEFORE exposing this site publicly" : ""}.`,
  );

// ============================================================
// MONGODB
// ============================================================
let mongoClient = null;
let db = null;
let dbState = MONGODB_URI ? "connecting" : "not_configured";
let reconnectTimer = null;

const col = (name) => {
  if (!db) throw new HttpError(503, DB_MESSAGE(), "DB_UNAVAILABLE");
  return db.collection(name);
};
function DB_MESSAGE() {
  return dbState === "not_configured"
    ? "The database is not configured yet. Add MONGODB_URI to your .env file (or Render environment) and restart."
    : "The database is not reachable right now. Please try again in a moment.";
}

async function ensureIndexes(d) {
  const make = async (c, spec, opts) => {
    try {
      await d.collection(c).createIndex(spec, opts);
    } catch (e) {
      console.error(`Index warning (${c}):`, e.message);
    }
  };
  await make("files", { id: 1 }, { unique: true });
  await make("files", { folderId: 1, trashed: 1, name: 1 });
  await make("files", { trashed: 1, trashRoot: 1 });
  await make("files", { favorite: 1, trashed: 1 });
  await make("files", { group: 1, trashed: 1 });
  await make("files", { category: 1 });
  await make("files", { ext: 1 });
  await make("files", { recentAt: -1 });
  await make("files", { createdAt: -1 });
  await make("files", { name: 1 });
  await make("files", { checksum: 1 });
  await make("folders", { id: 1 }, { unique: true });
  await make("folders", { parentId: 1, trashed: 1 });
  await make("folders", { trashed: 1, trashRoot: 1 });
  await make("folders", { name: 1 });
  await make("shares", { token: 1 }, { unique: true });
  await make("shares", { id: 1 }, { unique: true });
  await make("shares", { fileId: 1 });
  // Share metadata disappears 30 days after the link expires.
  await make(
    "shares",
    { expiresAtDate: 1 },
    { expireAfterSeconds: 30 * 86400 },
  );
  await make("sessions", { expiresAtDate: 1 }, { expireAfterSeconds: 0 });
  await make("activity", { ts: -1 });
  await make("activity", { id: 1 }, { unique: true });
  await make("activity", { action: 1, ts: -1 });
}

async function connectDb({ autoImport = true } = {}) {
  if (!MONGODB_URI) {
    dbState = "not_configured";
    return null;
  }
  clearTimeout(reconnectTimer);
  try {
    dbState = "connecting";
    mongoClient = new MongoClient(MONGODB_URI, {
      serverSelectionTimeoutMS: 8000,
      maxPoolSize: 10,
    });
    await mongoClient.connect();
    const named = process.env.MONGODB_DB_NAME;
    let d = mongoClient.db(named || undefined);
    if (!named && d.databaseName === "test") d = mongoClient.db("myvault");
    await d.command({ ping: 1 });
    await ensureIndexes(d);
    db = d;
    dbState = "connected";
    console.log(`✅ MongoDB connected (database "${d.databaseName}")`);
    if (autoImport)
      importLegacyMetadata().catch((e) =>
        console.error("Legacy import skipped:", e.message),
      );
    return db;
  } catch (error) {
    dbState = "error";
    db = null;
    console.error("❌ MongoDB connection failed:", error.message);
    try {
      await mongoClient?.close();
    } catch {}
    mongoClient = null;
    reconnectTimer = setTimeout(() => connectDb({ autoImport }), 15000);
    if (reconnectTimer.unref) reconnectTimer.unref();
    return null;
  }
}

// ============================================================
// LEGACY IMPORT — safe, additive migration from the earlier MyVault that
// kept metadata as JSON in IDrive (metadata/meta.json). Nothing is deleted or
// overwritten: existing Mongo records win, IDrive objects are untouched and the
// old JSON files stay in the bucket as a backup.
// ============================================================
async function importLegacyMetadata({ force = false, log = console.log } = {}) {
  if (!db || !storage.isConfigured()) return { skipped: "not configured" };
  const files = db.collection("files");
  const folders = db.collection("folders");
  if (
    !force &&
    ((await files.countDocuments({}, { limit: 1 })) ||
      (await folders.countDocuments({}, { limit: 1 })))
  )
    return { skipped: "database already has data" };

  const meta = await storage.getJSON(LEGACY_META_KEY, null);
  if (!meta) return { skipped: "no legacy metadata found in IDrive" };
  const activity = (await storage.getJSON(LEGACY_ACTIVITY_KEY, [])) || [];
  const legacyFiles = Array.isArray(meta.files) ? meta.files : [];
  const legacyFolders = Array.isArray(meta.folders) ? meta.folders : [];
  const legacyShares = Array.isArray(meta.shareLinks) ? meta.shareLinks : [];
  log(
    `Importing legacy data: ${legacyFiles.length} files, ${legacyFolders.length} folders, ${legacyShares.length} shares, ${activity.length} activity entries`,
  );

  const now = Date.now();
  let nFiles = 0,
    nFolders = 0,
    nShares = 0,
    nAct = 0;

  for (const f of legacyFolders) {
    if (!f?.id) continue;
    const r = await folders.updateOne(
      { id: String(f.id) },
      {
        $setOnInsert: {
          id: String(f.id),
          name: cleanName(f.name) || "Folder",
          parentId: f.parentId || "root",
          favorite: !!f.favorite,
          trashed: !!f.trashed,
          trashedAt: f.trashed ? f.updatedAt || now : null,
          trashRoot: null,
          createdAt: f.createdAt || now,
          updatedAt: f.updatedAt || f.createdAt || now,
        },
      },
      { upsert: true },
    );
    if (r.upsertedCount) nFolders++;
  }
  for (const f of legacyFiles) {
    if (!f?.id) continue;
    const name = cleanName(f.name) || "unnamed";
    const ext =
      extOf(name) ||
      String(f.ext || "")
        .toLowerCase()
        .replace(/[^a-z0-9_+-]/g, "")
        .slice(0, 20);
    const cat = classify(ext, name);
    const r = await files.updateOne(
      { id: String(f.id) },
      {
        $setOnInsert: {
          id: String(f.id),
          name,
          ext,
          mime: MIME_RE.test(String(f.mime || ""))
            ? f.mime
            : EXT_MIME[ext] || "application/octet-stream",
          size: Number(f.size) || 0,
          category: cat.category,
          group: cat.group,
          folderId: f.folderId || "root",
          storageKey: f.storageKey || f.storedName || null,
          bucket: storage.BUCKET || null,
          checksum: null,
          favorite: !!f.favorite,
          trashed: !!f.trashed,
          trashedAt: f.trashed ? f.updatedAt || now : null,
          trashRoot: null,
          createdAt: f.createdAt || now,
          updatedAt: f.updatedAt || f.createdAt || now,
          openedAt: f.openedAt || null,
          recentAt: Math.max(
            f.openedAt || 0,
            f.updatedAt || 0,
            f.createdAt || 0,
          ),
        },
      },
      { upsert: true },
    );
    if (r.upsertedCount) nFiles++;
  }
  for (const s of legacyShares) {
    if (!s?.token || !s.fileId) continue;
    const r = await db.collection("shares").updateOne(
      { token: String(s.token) },
      {
        $setOnInsert: {
          id: newId(),
          token: String(s.token),
          fileId: String(s.fileId),
          fileName: s.fileName || "",
          permission: "both",
          expires: s.expires || now,
          expiresAtDate: new Date(s.expires || now),
          createdAt: now,
          passwordHash: s.password ? hashPassword(String(s.password)) : null,
          maxDownloads: null,
          downloads: 0,
          views: 0,
        },
      },
      { upsert: true },
    );
    if (r.upsertedCount) nShares++;
  }
  for (const a of activity) {
    if (!a?.id) continue;
    const r = await db.collection("activity").updateOne(
      { id: String(a.id) },
      {
        $setOnInsert: {
          id: String(a.id),
          action: String(a.action || ""),
          name: String(a.name || ""),
          ts: a.ts || now,
        },
      },
      { upsert: true },
    );
    if (r.upsertedCount) nAct++;
  }
  // Folders that were trashed in the old app: trash their contents too.
  for (const f of await folders.find({ trashed: true }).toArray())
    await trashTreeContents(f.id);

  // Verify: every legacy id must now exist in MongoDB.
  const have = new Set(
    (await files.find({}, { projection: { id: 1 } }).toArray()).map(
      (x) => x.id,
    ),
  );
  const missing = legacyFiles.filter((f) => f?.id && !have.has(String(f.id)));
  const result = {
    files: nFiles,
    folders: nFolders,
    shares: nShares,
    activity: nAct,
    verifiedMissing: missing.length,
  };
  log(`✅ Legacy import done: ${JSON.stringify(result)}`);
  if (missing.length)
    log(`⚠️  ${missing.length} legacy files could not be verified in MongoDB.`);
  return result;
}

// ============================================================
// APP + SECURITY MIDDLEWARE
// ============================================================
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1); // Render sits behind a proxy

const APP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "frame-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self'",
].join("; ");

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=()",
  );
  res.setHeader("Content-Security-Policy", APP_CSP);
  if (IS_PROD)
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=15552000; includeSubDomains",
    );
  if (req.path.startsWith("/api/")) res.setHeader("Cache-Control", "no-store");
  next();
});

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(cookieParser(SESSION_SECRET));

const ah = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// ---------- login rate limiting (failed attempts only) ----------
const failedLogins = new Map();
const LOGIN_WINDOW = 15 * 60 * 1000;
const LOGIN_MAX_FAILS = 8;
function limiterCheck(map, key, max) {
  const rec = map.get(key);
  if (!rec) return 0;
  if (Date.now() - rec.first > LOGIN_WINDOW) {
    map.delete(key);
    return 0;
  }
  return rec.count >= max
    ? Math.ceil((rec.first + LOGIN_WINDOW - Date.now()) / 1000)
    : 0;
}
function limiterFail(map, key) {
  const rec = map.get(key);
  if (!rec || Date.now() - rec.first > LOGIN_WINDOW)
    map.set(key, { count: 1, first: Date.now() });
  else rec.count++;
}
setInterval(
  () => {
    const now = Date.now();
    for (const m of [failedLogins, failedShare])
      for (const [k, v] of m) if (now - v.first > LOGIN_WINDOW) m.delete(k);
  },
  5 * 60 * 1000,
).unref();
const failedShare = new Map();

// ---------- sessions (MongoDB; in-memory only in dev without a database) ----------
const memSessions = new Map();
async function createSession(req) {
  const token = crypto.randomBytes(32).toString("hex");
  const doc = {
    _id: sha256Hex(token),
    csrf: crypto.randomBytes(24).toString("hex"),
    createdAt: Date.now(),
    expiresAt: Date.now() + SESSION_MS,
    expiresAtDate: new Date(Date.now() + SESSION_MS),
    ip: req.ip,
  };
  if (db) await db.collection("sessions").insertOne(doc);
  else if (!IS_PROD && dbState === "not_configured")
    memSessions.set(doc._id, doc);
  else throw new HttpError(503, DB_MESSAGE(), "DB_UNAVAILABLE");
  return { token, ...doc };
}
async function loadSession(req) {
  const token = req.signedCookies?.[COOKIE_NAME];
  if (!token || typeof token !== "string") return null;
  const id = sha256Hex(token);
  let doc = null;
  if (db) {
    try {
      doc = await db.collection("sessions").findOne({ _id: id });
    } catch {
      throw new HttpError(503, DB_MESSAGE(), "DB_UNAVAILABLE");
    }
  } else doc = memSessions.get(id) || null;
  if (!doc) return null;
  if (doc.expiresAt <= Date.now()) {
    // The backend is the authority on expiry, whatever the browser timer says.
    if (db)
      await db
        .collection("sessions")
        .deleteOne({ _id: id })
        .catch(() => {});
    memSessions.delete(id);
    return null;
  }
  return doc;
}
async function destroySession(req) {
  const token = req.signedCookies?.[COOKIE_NAME];
  if (!token) return;
  const id = sha256Hex(token);
  memSessions.delete(id);
  if (db)
    await db
      .collection("sessions")
      .deleteOne({ _id: id })
      .catch(() => {});
}
const cookieOpts = () => ({
  httpOnly: true,
  signed: true,
  sameSite: "lax",
  secure: IS_PROD,
  path: "/",
});

function sameOrigin(req) {
  const origin = req.get("origin");
  if (!origin) return true;
  try {
    return new URL(origin).host === req.get("host");
  } catch {
    return false;
  }
}
function csrfOk(req, session) {
  const sent = req.get("x-csrf-token") || str(req.body?._csrf);
  if (!sent || sent.length !== session.csrf.length) return false;
  return crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(session.csrf));
}

const requireAuth = ah(async (req, res, next) => {
  const session = await loadSession(req);
  if (!session)
    throw new HttpError(
      401,
      "Your session has expired. Please log in again.",
      "SESSION_EXPIRED",
    );
  if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    if (!sameOrigin(req) || !csrfOk(req, session))
      throw new HttpError(
        403,
        "Security check failed. Refresh the page and try again.",
        "CSRF",
      );
  }
  req.session = session;
  next();
});
const needDb = (req, res, next) => {
  if (!db) return next(new HttpError(503, DB_MESSAGE(), "DB_UNAVAILABLE"));
  next();
};
const needStorage = (req, res, next) => {
  if (!storage.isConfigured())
    return next(
      new HttpError(
        503,
        "File storage (IDrive e2) is not configured yet. Add the IDRIVE_* values to your .env file and restart.",
        "STORAGE_NOT_CONFIGURED",
      ),
    );
  next();
};

// ============================================================
// HEALTH (public, never reveals secrets)
// ============================================================
let storageHealthCache = { at: 0, value: "not_configured" };
async function checkStorageHealth() {
  if (!storage.isConfigured()) return "not_configured";
  if (Date.now() - storageHealthCache.at < 30000)
    return storageHealthCache.value;
  let value;
  try {
    await Promise.race([
      storage.checkConnection(),
      new Promise((_, rej) =>
        setTimeout(() => rej(new Error("timeout")), 6000),
      ),
    ]);
    value = "connected";
  } catch {
    value = "error";
  }
  storageHealthCache = { at: Date.now(), value };
  return value;
}
async function checkDbHealth() {
  if (!db) return dbState === "not_configured" ? "not_configured" : dbState;
  try {
    await Promise.race([
      db.command({ ping: 1 }),
      new Promise((_, rej) =>
        setTimeout(() => rej(new Error("timeout")), 4000),
      ),
    ]);
    return "connected";
  } catch {
    return "error";
  }
}
app.get(
  "/api/health",
  ah(async (req, res) => {
    const [database, st] = await Promise.all([
      checkDbHealth(),
      checkStorageHealth(),
    ]);
    res.json({
      status:
        database === "connected" && st === "connected" ? "ok" : "degraded",
      server: true,
      database,
      storage: st,
    });
  }),
);
app.get(
  "/api/health/database",
  ah(async (req, res) => res.json({ database: await checkDbHealth() })),
);
app.get(
  "/api/health/storage",
  ah(async (req, res) => res.json({ storage: await checkStorageHealth() })),
);

// ============================================================
// AUTHENTICATION
// ============================================================
function passwordOk(input) {
  const a = crypto.createHash("sha256").update(String(input)).digest();
  const b = crypto.createHash("sha256").update(VAULT_PASSWORD).digest();
  return crypto.timingSafeEqual(a, b);
}

app.post(
  "/api/auth/login",
  ah(async (req, res) => {
    const wait = limiterCheck(failedLogins, req.ip, LOGIN_MAX_FAILS);
    if (wait) {
      res.setHeader("Retry-After", String(wait));
      throw new HttpError(
        429,
        "Too many incorrect attempts. Try again in a few minutes.",
        "RATE_LIMITED",
      );
    }
    const password = str(req.body?.password);
    if (!password) throw new HttpError(400, "Password required", "BAD_REQUEST");
    if (!passwordOk(password)) {
      limiterFail(failedLogins, req.ip);
      await new Promise((r) => setTimeout(r, 400)); // slow down guessing
      throw new HttpError(401, "Incorrect password", "BAD_PASSWORD");
    }
    failedLogins.delete(req.ip);
    const s = await createSession(req);
    res.cookie(COOKIE_NAME, s.token, { ...cookieOpts(), maxAge: SESSION_MS });
    res.json({ ok: true, expires: s.expiresAt, csrf: s.csrf });
  }),
);

app.post(
  "/api/auth/logout",
  ah(async (req, res) => {
    const session = await loadSession(req).catch(() => null);
    if (session && !csrfOk(req, session))
      throw new HttpError(
        403,
        "Security check failed. Refresh the page and try again.",
        "CSRF",
      );
    await destroySession(req);
    res.clearCookie(COOKIE_NAME, cookieOpts());
    res.json({ ok: true });
  }),
);

app.get(
  "/api/auth/session",
  ah(async (req, res) => {
    const s = await loadSession(req);
    if (!s) return res.status(401).json({ ok: false });
    res.json({ ok: true, expires: s.expiresAt, csrf: s.csrf });
  }),
);

// ============================================================
// PUBLIC SHARE LINKS (no login; separate permissions)
// ============================================================
const PERMISSIONS = ["view", "download", "both"];

function pubShare(s) {
  return {
    id: s.id,
    token: s.token,
    fileId: s.fileId,
    fileName: s.fileName,
    permission: s.permission,
    expires: s.expires,
    createdAt: s.createdAt,
    hasPassword: !!s.passwordHash,
    maxDownloads: s.maxDownloads ?? null,
    downloads: s.downloads || 0,
    views: s.views || 0,
    expired: s.expires <= Date.now(),
  };
}

/** Validates token, expiry, password, file. Never reveals why beyond the status. */
async function resolveShare(req, token, password, { needsAccess = true } = {}) {
  if (!/^[a-f0-9]{32,64}$/.test(token))
    throw new HttpError(404, "This link is not valid.", "SHARE_NOT_FOUND");
  const key = `${req.ip}:${token}`;
  const wait = limiterCheck(failedShare, key, 8);
  if (wait)
    throw new HttpError(
      429,
      "Too many incorrect passwords. Try again later.",
      "RATE_LIMITED",
    );
  const share = await col("shares").findOne({ token });
  if (!share)
    throw new HttpError(
      404,
      "This link is not valid or was revoked.",
      "SHARE_NOT_FOUND",
    );
  if (share.expires <= Date.now())
    throw new HttpError(410, "This link has expired.", "SHARE_EXPIRED");
  if (share.passwordHash && !(needsAccess === "info")) {
    if (!verifyPassword(password || "", share.passwordHash)) {
      limiterFail(failedShare, key);
      throw new HttpError(
        401,
        password ? "Incorrect password." : "Password required.",
        "SHARE_PASSWORD",
      );
    }
  }
  const file = await col("files").findOne({
    id: share.fileId,
    trashed: { $ne: true },
  });
  if (!file)
    throw new HttpError(
      404,
      "The shared file is no longer available.",
      "SHARE_NOT_FOUND",
    );
  return { share, file };
}

function sharePage(res, status, title, bodyHtml) {
  res.status(status).set({
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy":
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex",
  })
    .send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${escapeHtml(title)} — MyVault</title><style>
:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:#f5f7fb;color:#1a202c;padding:16px}
@media(prefers-color-scheme:dark){body{background:#0a0e1a;color:#e8ecf4}.card{background:#161d33;border-color:#232c47}input{background:#0a0e1a;color:#e8ecf4;border-color:#232c47}.muted{color:#8a93a8}}
.card{width:100%;max-width:420px;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:28px}h1{font-size:18px;margin:0 0 4px;word-break:break-word}.muted{color:#64748b;font-size:13px;margin:0 0 18px}
input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font:inherit;margin-bottom:12px}
button{font:inherit;font-weight:600;padding:10px 16px;border-radius:8px;border:1px solid #4f7cff;background:#4f7cff;color:#fff;cursor:pointer;margin-right:8px}button.alt{background:transparent;color:#4f7cff}
.err{color:#dc2626;font-size:13px;margin-bottom:12px}.brand{font-weight:700;margin-bottom:14px}.foot{margin-top:22px;font-size:12px;color:#94a3b8}.foot a{color:inherit}
</style></head><body><main class="card"><div class="brand">MyVault</div>${bodyHtml}<div class="foot">Made with ❤️ by <a href="https://sanchitbuilds.vercel.app/" target="_blank" rel="noopener noreferrer">SanchitBuilds.com</a></div></main></body></html>`);
}

function shareLanding(res, token, share, file, errorMsg, status = 200) {
  const protectedLink = !!share?.passwordHash;
  const canView =
    share &&
    (share.permission === "view" || share.permission === "both") &&
    previewKindFor(file?.ext, file?.mime);
  const canDownload =
    share && (share.permission === "download" || share.permission === "both");
  const pwField = protectedLink
    ? `<input type="password" name="password" placeholder="Password" autocomplete="off" required>`
    : "";
  const heading = protectedLink ? "Protected file" : escapeHtml(file.name);
  const sub = protectedLink
    ? "Enter the password to continue."
    : `${escapeHtml(formatBytes(file.size))} · shared with you`;
  const btns = [
    canDownload
      ? `<button type="submit" formaction="/s/${token}/download">Download</button>`
      : "",
    canView
      ? `<button type="submit" class="alt" formaction="/s/${token}/view" formtarget="_blank">View</button>`
      : "",
  ].join("");
  sharePage(
    res,
    status,
    "Shared file",
    `<h1>${heading}</h1><p class="muted">${sub}</p>${errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : ""}<form method="post" action="/s/${token}/download">${pwField}${btns || '<p class="muted">This link does not allow viewing or downloading.</p>'}</form>`,
  );
}

function sharePageError(res, err) {
  const status = err.status || 500;
  sharePage(
    res,
    status,
    "Link unavailable",
    `<h1>Link unavailable</h1><p class="muted">${escapeHtml(status >= 500 ? "Something went wrong. Please try again later." : err.message)}</p>`,
  );
}

app.get(
  "/s/:token",
  needDb,
  ah(async (req, res) => {
    try {
      const { share, file } = await resolveShare(req, req.params.token, "", {
        needsAccess: "info",
      });
      shareLanding(res, req.params.token, share, file);
    } catch (e) {
      sharePageError(
        res,
        e instanceof HttpError ? e : new HttpError(500, "error"),
      );
      if (!(e instanceof HttpError)) console.error(e);
    }
  }),
);

async function shareAction(req, res, mode) {
  const token = req.params.token;
  try {
    const { share, file } = await resolveShare(
      req,
      token,
      str(req.body?.password),
    );
    const allowed =
      mode === "download" ? ["download", "both"] : ["view", "both"];
    if (!allowed.includes(share.permission))
      throw new HttpError(
        403,
        "This link does not allow that action.",
        "SHARE_FORBIDDEN",
      );
    if (mode === "view" && !previewKindFor(file.ext, file.mime))
      throw new HttpError(
        415,
        "Preview unavailable for this file type.",
        "NO_PREVIEW",
      );
    if (mode === "download") {
      // Atomic download-limit check + count.
      const updated = await col("shares").findOneAndUpdate(
        {
          token,
          $or: [
            { maxDownloads: null },
            { maxDownloads: { $exists: false } },
            { $expr: { $lt: ["$downloads", "$maxDownloads"] } },
          ],
        },
        { $inc: { downloads: 1 } },
      );
      if (!updated)
        throw new HttpError(
          410,
          "The download limit for this link has been reached.",
          "SHARE_LIMIT",
        );
    } else {
      await col("shares").updateOne({ token }, { $inc: { views: 1 } });
    }
    await logActivity(
      mode === "download" ? "shared download" : "shared view",
      file.name,
    );
    if (mode === "download") await sendDownload(req, res, file);
    else await sendPreview(req, res, file);
  } catch (e) {
    if (res.headersSent) return res.destroy();
    if (e.code === "SHARE_PASSWORD") {
      const share = await col("shares").findOne({ token });
      const file = share && (await col("files").findOne({ id: share.fileId }));
      if (share && file)
        return shareLanding(res, token, share, file, e.message, 401);
    }
    if (!(e instanceof HttpError)) console.error(e);
    sharePageError(
      res,
      e instanceof HttpError ? e : new HttpError(500, "error"),
    );
  }
}
app.post(
  "/s/:token/download",
  needDb,
  needStorage,
  ah((req, res) => shareAction(req, res, "download")),
);
app.post(
  "/s/:token/view",
  needDb,
  needStorage,
  ah((req, res) => shareAction(req, res, "view")),
);

// JSON info about a share link (name only when no password is required)
app.get(
  "/api/share/:token",
  needDb,
  ah(async (req, res) => {
    const { share, file } = await resolveShare(req, req.params.token, "", {
      needsAccess: "info",
    });
    res.json(
      share.passwordHash
        ? { needPassword: true, permission: share.permission }
        : {
            name: file.name,
            size: file.size,
            ext: file.ext,
            permission: share.permission,
            needPassword: false,
          },
    );
  }),
);
// Older links looked like /api/share/<token>/download — keep them working.
app.get(
  "/api/share/:token/download",
  needDb,
  needStorage,
  ah(async (req, res) => {
    const share = await col("shares").findOne({ token: req.params.token });
    if (share?.passwordHash)
      return res.redirect(302, `/s/${encodeURIComponent(req.params.token)}`);
    return shareAction(req, res, "download");
  }),
);

// ============================================================
// STATIC FILES — only the three frontend files are public.
// (The project folder itself is NEVER served, so .env / server.js stay private.)
// ============================================================
const sendAsset = (name, type) => (req, res) =>
  res
    .type(type)
    .set("Cache-Control", "no-cache")
    .sendFile(path.join(__dirname, name));
app.get("/", sendAsset("index.html", "html"));
app.get("/index.html", sendAsset("index.html", "html"));
app.get("/style.css", sendAsset("style.css", "css"));
app.get("/script.js", sendAsset("script.js", "js"));
app.get("/favicon.ico", (req, res) => res.status(204).end());

// ============================================================
// EVERYTHING BELOW REQUIRES LOGIN + DATABASE
// ============================================================
app.use("/api", requireAuth, needDb);

// ---------- shared helpers ----------
async function logActivity(action, name) {
  try {
    await col("activity").insertOne({
      id: newId(),
      action,
      name: String(name || "").slice(0, 255),
      ts: Date.now(),
    });
  } catch (e) {
    console.error("Activity log failed:", e.message);
  }
}

function pubFile(f, folderMap) {
  const category = f.category || classify(f.ext, f.name).category;
  const out = {
    id: f.id,
    name: f.name,
    ext: f.ext || "",
    mime: f.mime || "application/octet-stream",
    size: f.size || 0,
    category,
    group: f.group || CATEGORY_TO_GROUP[category] || "other",
    folderId: f.folderId || "root",
    favorite: !!f.favorite,
    trashed: !!f.trashed,
    trashedAt: f.trashedAt || null,
    createdAt: f.createdAt,
    updatedAt: f.updatedAt,
    openedAt: f.openedAt || null,
    recentAt: f.recentAt || null,
    checksum: f.checksum || null,
    previewKind: previewKindFor(f.ext, f.mime),
  };
  if (folderMap) out.location = pathNames(f.folderId || "root", folderMap);
  return out;
}
function pubFolder(f, folderMap) {
  const out = {
    id: f.id,
    name: f.name,
    parentId: f.parentId || "root",
    favorite: !!f.favorite,
    trashed: !!f.trashed,
    trashedAt: f.trashedAt || null,
    createdAt: f.createdAt,
    updatedAt: f.updatedAt,
  };
  if (folderMap) out.location = pathNames(f.parentId || "root", folderMap);
  return out;
}
async function loadFolderMap() {
  const all = await col("folders")
    .find({}, { projection: { _id: 0, id: 1, name: 1, parentId: 1 } })
    .toArray();
  return new Map(all.map((f) => [f.id, f]));
}
async function decorateFiles(list) {
  if (!list.length) return [];
  const map = await loadFolderMap();
  return list.map((f) => pubFile(f, map));
}
async function decorateFolders(list) {
  if (!list.length) return [];
  const map = await loadFolderMap();
  return list.map((f) => pubFolder(f, map));
}

const NOPROJ = { projection: { _id: 0 } };
const COLLATION = { locale: "en", strength: 2, numericOrdering: true };

async function getFileDoc(id, { includeTrashed = false } = {}) {
  if (!isId(id)) throw new HttpError(404, "File not found", "NOT_FOUND");
  const f = await col("files").findOne(
    includeTrashed ? { id } : { id, trashed: { $ne: true } },
    NOPROJ,
  );
  if (!f) throw new HttpError(404, "File not found", "NOT_FOUND");
  return f;
}
async function getFolderDoc(id, { includeTrashed = false } = {}) {
  if (!isId(id)) throw new HttpError(404, "Folder not found", "NOT_FOUND");
  const f = await col("folders").findOne(
    includeTrashed ? { id } : { id, trashed: { $ne: true } },
    NOPROJ,
  );
  if (!f) throw new HttpError(404, "Folder not found", "NOT_FOUND");
  return f;
}
async function assertFolderTarget(folderId) {
  if (!folderId || folderId === "root") return "root";
  await getFolderDoc(folderId);
  return folderId;
}
async function nameTaken(collection, filter, name, exceptId) {
  const q = { ...filter, name };
  if (exceptId) q.id = { $ne: exceptId };
  return !!(await col(collection).findOne(q, {
    collation: COLLATION,
    projection: { _id: 1 },
  }));
}
async function uniqueName(collection, filter, name, exceptId) {
  if (!(await nameTaken(collection, filter, name, exceptId))) return name;
  const [stem, ext] = splitName(name);
  for (let i = 1; i < 1000; i++) {
    const candidate = `${stem} (${i})${ext}`;
    if (!(await nameTaken(collection, filter, candidate, exceptId)))
      return candidate;
  }
  return `${stem} (${newId().slice(0, 6)})${ext}`;
}
async function usedBytes() {
  const r = await col("files")
    .aggregate([{ $group: { _id: null, total: { $sum: "$size" } } }])
    .toArray();
  return r[0]?.total || 0;
}
function queryLimit(v, def, max) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? Math.min(n, max) : def;
}
function querySkip(v) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}
const SORTS = {
  "name-asc": { name: 1 },
  "name-desc": { name: -1 },
  newest: { createdAt: -1 },
  oldest: { createdAt: 1 },
  largest: { size: -1 },
  smallest: { size: 1 },
  type: { ext: 1, name: 1 },
  modified: { updatedAt: -1 },
};
function typeFilter(type) {
  if (!type || type === "all") return {};
  if (type === "pdf") return { category: "pdf" };
  if (FILTER_GROUPS.includes(type)) return { group: type };
  return {};
}

// ---------- config ----------
app.get("/api/config", (req, res) => {
  res.json({
    maxFileSize: MAX_FILE_SIZE,
    storageLimit: STORAGE_LIMIT,
    sessionHours: SESSION_HOURS,
    maxConcurrentUploads: MAX_CONCURRENT_UPLOADS,
    storageConfigured: storage.isConfigured(),
  });
});

// ============================================================
// STREAMING HELPERS (download / preview)
// ============================================================
async function pipeObject(req, res, file, headers, rangeOverride) {
  const range =
    rangeOverride ||
    (/^bytes=\d*-\d*$/.test(req.headers.range || "")
      ? req.headers.range
      : null);
  let obj;
  try {
    obj = await storage.getFile(file.storageKey, range);
  } catch (e) {
    if (storage.isNotFound(e))
      throw new HttpError(
        404,
        "This file is missing from storage. Run the integrity check on the Storage page.",
        "OBJECT_MISSING",
      );
    if (e.$metadata?.httpStatusCode === 416) {
      res.status(416).end();
      return;
    }
    throw e;
  }
  const partial = !rangeOverride && !!range && !!obj.ContentRange;
  res.status(partial ? 206 : 200);
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.setHeader("Accept-Ranges", "bytes");
  if (obj.ContentLength !== undefined)
    res.setHeader("Content-Length", obj.ContentLength);
  if (partial) res.setHeader("Content-Range", obj.ContentRange);
  res.on("close", () => obj.Body.destroy?.());
  obj.Body.on("error", (err) => {
    console.error("Stream error:", err.message);
    res.destroy(err);
  });
  obj.Body.pipe(res);
}

const NEVER_INLINE_TYPES = /html|xml|javascript|svg|xhtml/i;
async function sendDownload(req, res, file) {
  const type = NEVER_INLINE_TYPES.test(file.mime || "")
    ? "application/octet-stream"
    : file.mime || "application/octet-stream";
  await pipeObject(req, res, file, {
    "Content-Type": type,
    "Content-Disposition": contentDisposition("attachment", file.name),
    "Cache-Control": "private, no-store",
  });
}

async function sendPreview(req, res, file) {
  const kind = previewKindFor(file.ext, file.mime);
  if (!kind)
    throw new HttpError(
      415,
      "Preview unavailable for this file type.",
      "NO_PREVIEW",
    );
  const headers = {
    "Content-Type": previewContentType(kind, file.ext),
    "Content-Disposition": contentDisposition("inline", file.name),
    "Cache-Control": "private, max-age=60",
  };
  // Sandbox everything except PDF (browser PDF viewers need to run unsandboxed).
  if (kind !== "pdf")
    headers["Content-Security-Policy"] =
      "default-src 'none'; img-src data:; media-src 'self'; style-src 'unsafe-inline'; sandbox";
  let range = null;
  if (kind === "text") {
    range = `bytes=0-${TEXT_PREVIEW_BYTES - 1}`;
    if (file.size > TEXT_PREVIEW_BYTES) headers["X-Preview-Truncated"] = "1";
  }
  await pipeObject(req, res, file, headers, range);
}

// ============================================================
// FILES
// ============================================================
app.get(
  "/api/files",
  ah(async (req, res) => {
    const q = req.query;
    const filter = {
      trashed: str(q.trashed) === "true" ? true : { $ne: true },
    };
    if (str(q.trashed) === "true") filter.trashRoot = null;
    if (str(q.folderId)) filter.folderId = str(q.folderId);
    if (str(q.favorite) === "true") filter.favorite = true;
    Object.assign(filter, typeFilter(str(q.type)));
    const sort = { ...(SORTS[str(q.sort)] || SORTS["name-asc"]), id: 1 };
    const limit = queryLimit(q.limit, 200, 500);
    const skip = querySkip(q.skip);
    const total = await col("files").countDocuments(filter);
    const list = await col("files")
      .find(filter, NOPROJ)
      .collation(COLLATION)
      .sort(sort)
      .skip(skip)
      .limit(limit)
      .toArray();
    res.setHeader("X-Total-Count", String(total));
    res.json(
      str(q.trashed) === "true" || str(q.favorite) === "true"
        ? await decorateFiles(list)
        : list.map((f) => pubFile(f)),
    );
  }),
);

app.get(
  "/api/recent",
  ah(async (req, res) => {
    const filter = { trashed: { $ne: true } };
    const limit = queryLimit(req.query.limit, 30, 100);
    const list = await col("files")
      .find(filter, NOPROJ)
      .sort({ recentAt: -1, updatedAt: -1 })
      .limit(limit)
      .toArray();
    res.json(await decorateFiles(list));
  }),
);

// ---------- upload ----------
fs.mkdirSync(UPLOAD_TMP, { recursive: true });
async function cleanStaleTemp() {
  try {
    for (const name of await fsp.readdir(UPLOAD_TMP)) {
      const p = path.join(UPLOAD_TMP, name);
      const st = await fsp.stat(p);
      if (Date.now() - st.mtimeMs > 3600 * 1000)
        await fsp.unlink(p).catch(() => {});
    }
  } catch {}
}
cleanStaleTemp();
setInterval(cleanStaleTemp, 3600 * 1000).unref();

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOAD_TMP),
    filename: (req, file, cb) =>
      cb(null, crypto.randomBytes(16).toString("hex")), // no user text in the temp name
  }),
  limits: { fileSize: MAX_FILE_SIZE, files: 20 },
  // No fileFilter on purpose: any extension (or none) is accepted.
});

function sha256File(p) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash("sha256");
    fs.createReadStream(p)
      .on("data", (d) => h.update(d))
      .on("error", reject)
      .on("end", () => resolve(h.digest("hex")));
  });
}
async function readHeadLocal(p, n = 512) {
  const fh = await fsp.open(p, "r");
  try {
    const buf = Buffer.alloc(n);
    const { bytesRead } = await fh.read(buf, 0, n, 0);
    return buf.slice(0, bytesRead);
  } finally {
    await fh.close();
  }
}

app.post(
  "/api/files/upload",
  needStorage,
  ah(async (req, res, next) => {
    // Cheap early guard so an obviously too-big upload is refused before it is received.
    const len = parseInt(req.headers["content-length"] || "0", 10);
    if (len && (await usedBytes()) + len > STORAGE_LIMIT + 1024 * 1024) {
      res.setHeader("Connection", "close");
      throw new HttpError(
        413,
        `Not enough storage space left (limit ${formatBytes(STORAGE_LIMIT)}).`,
        "QUOTA_EXCEEDED",
      );
    }
    next();
  }),
  upload.array("files", 20),
  ah(async (req, res) => {
    const tempFiles = req.files || [];
    try {
      if (!tempFiles.length)
        throw new HttpError(400, "No file received.", "BAD_REQUEST");
      const folderId = await assertFolderTarget(
        str(req.body.folderId) || "root",
      );
      const mode = ["replace", "keep-both"].includes(str(req.body.onConflict))
        ? str(req.body.onConflict)
        : "ask";
      const created = [];
      const notes = [];

      for (const tf of tempFiles) {
        let name = cleanName(
          tempFiles.length === 1 && str(req.body.name)
            ? req.body.name
            : fixLatin1(tf.originalname),
        );
        name = name.split(/[\\/]/).pop();
        if (!name) name = "unnamed";
        const ext = extOf(name);
        const head = await readHeadLocal(tf.path);
        const { category, group } = classify(ext, name, head);
        const mime = decideMime(ext, head, tf.mimetype);

        let existing = await col("files").findOne(
          { folderId, name, trashed: { $ne: true } },
          { collation: COLLATION, projection: { _id: 0 } },
        );
        if (existing && mode === "ask")
          throw new HttpError(
            409,
            "A file with this name already exists.",
            "DUPLICATE",
            { existing: pubFile(existing), name },
          );
        if (existing && mode === "keep-both") {
          name = await uniqueName(
            "files",
            { folderId, trashed: { $ne: true } },
            name,
          );
          existing = null;
        }

        const used = await usedBytes();
        if (
          used - (existing ? existing.size || 0 : 0) + tf.size >
          STORAGE_LIMIT
        )
          throw new HttpError(
            413,
            `Not enough storage space left (limit ${formatBytes(STORAGE_LIMIT)}).`,
            "QUOTA_EXCEEDED",
          );

        const checksum = await sha256File(tf.path);
        const storageKey = `files/${newId()}`; // random key; the real name is metadata only
        await storage.uploadFile(tf.path, storageKey, mime, tf.size);

        const now = Date.now();
        let doc;
        try {
          if (existing) {
            await col("files").updateOne(
              { id: existing.id },
              {
                $set: {
                  name,
                  ext,
                  mime,
                  size: tf.size,
                  category,
                  group,
                  storageKey,
                  bucket: storage.BUCKET || null,
                  checksum,
                  updatedAt: now,
                  recentAt: now,
                },
              },
            );
            doc = {
              ...existing,
              name,
              ext,
              mime,
              size: tf.size,
              category,
              group,
              storageKey,
              checksum,
              updatedAt: now,
              recentAt: now,
            };
          } else {
            doc = {
              id: newId(),
              name,
              ext,
              mime,
              size: tf.size,
              category,
              group,
              folderId,
              storageKey,
              bucket: storage.BUCKET || null,
              checksum,
              favorite: false,
              trashed: false,
              trashedAt: null,
              trashRoot: null,
              createdAt: now,
              updatedAt: now,
              openedAt: null,
              recentAt: now,
            };
            await col("files").insertOne({ ...doc });
          }
        } catch (dbErr) {
          // Metadata failed after the object was stored: remove the orphaned object.
          await storage
            .deleteFile(storageKey)
            .catch((e) =>
              console.error("Orphan cleanup failed:", storageKey, e.message),
            );
          throw dbErr;
        }
        if (existing?.storageKey && existing.storageKey !== storageKey)
          await storage
            .deleteFile(existing.storageKey)
            .catch((e) =>
              console.error("Old object cleanup failed:", e.message),
            );

        const same = await col("files").findOne(
          { checksum, id: { $ne: doc.id }, trashed: { $ne: true } },
          { projection: { _id: 0, name: 1 } },
        );
        if (same) notes.push({ name, sameContentAs: same.name });
        await logActivity(existing ? "replaced" : "uploaded", name);
        created.push(pubFile(doc));
      }
      res.json(
        tempFiles.length === 1
          ? { ...created[0], notes }
          : { files: created, notes },
      );
    } finally {
      for (const tf of tempFiles) fsp.unlink(tf.path).catch(() => {});
    }
  }),
);

app.get(
  "/api/files/:id",
  ah(async (req, res) => res.json(pubFile(await getFileDoc(req.params.id)))),
);

app.get(
  "/api/files/:id/details",
  ah(async (req, res) => {
    const f = await getFileDoc(req.params.id, { includeTrashed: true });
    const map = await loadFolderMap();
    const shares = await col("shares").countDocuments({
      fileId: f.id,
      expires: { $gt: Date.now() },
    });
    let storageStatus = "unknown";
    if (storage.isConfigured() && f.storageKey) {
      try {
        const head = await storage.headFile(f.storageKey);
        storageStatus = !head
          ? "missing"
          : head.ContentLength === f.size
            ? "ok"
            : "size-mismatch";
      } catch {
        storageStatus = "unreachable";
      }
    }
    res.json({ ...pubFile(f, map), activeShares: shares, storageStatus });
  }),
);

app.get(
  "/api/files/:id/download",
  needStorage,
  ah(async (req, res) => {
    const f = await getFileDoc(req.params.id);
    await col("files").updateOne(
      { id: f.id },
      { $set: { openedAt: Date.now(), recentAt: Date.now() } },
    );
    await logActivity("downloaded", f.name);
    await sendDownload(req, res, f);
  }),
);

app.get(
  "/api/files/:id/preview",
  needStorage,
  ah(async (req, res) => {
    const f = await getFileDoc(req.params.id);
    const thumb = str(req.query.thumb) === "1";
    const continuation =
      req.headers.range && !/^bytes=0-/.test(req.headers.range);
    if (!thumb && !continuation) {
      await col("files").updateOne(
        { id: f.id },
        { $set: { openedAt: Date.now(), recentAt: Date.now() } },
      );
      await logActivity("opened", f.name);
    }
    await sendPreview(req, res, f);
  }),
);

async function renameFileDoc(f, rawName) {
  const name = cleanName(rawName);
  if (!name) throw new HttpError(400, "Please enter a name.", "BAD_REQUEST");
  if (
    await nameTaken(
      "files",
      { folderId: f.folderId, trashed: { $ne: true } },
      name,
      f.id,
    )
  )
    throw new HttpError(
      409,
      "A file with this name already exists in this folder.",
      "DUPLICATE",
    );
  const ext = extOf(name);
  const cat = classify(ext, name);
  const now = Date.now();
  await col("files").updateOne(
    { id: f.id },
    {
      $set: {
        name,
        ext,
        category: cat.category,
        group: cat.group,
        updatedAt: now,
        recentAt: now,
      },
    },
  );
  await logActivity("renamed", name);
  return { ...f, name, ext, ...cat, updatedAt: now };
}
async function moveFileDoc(f, targetId) {
  const folderId = await assertFolderTarget(targetId || "root");
  if (folderId === f.folderId) return f;
  const name = await uniqueName(
    "files",
    { folderId, trashed: { $ne: true } },
    f.name,
    f.id,
  );
  const now = Date.now();
  await col("files").updateOne(
    { id: f.id },
    { $set: { folderId, name, updatedAt: now, recentAt: now } },
  );
  await logActivity("moved", name);
  return { ...f, folderId, name, updatedAt: now };
}

app.patch(
  "/api/files/:id",
  ah(async (req, res) => {
    let f = await getFileDoc(req.params.id);
    const { name, folderId } = req.body || {};
    if (typeof name === "string") f = await renameFileDoc(f, name);
    if (typeof folderId === "string") f = await moveFileDoc(f, folderId);
    res.json(pubFile(f));
  }),
);

app.post(
  "/api/files/:id/move",
  ah(async (req, res) => {
    const f = await getFileDoc(req.params.id);
    res.json(pubFile(await moveFileDoc(f, str(req.body?.folderId) || "root")));
  }),
);

async function copyFileDoc(src, targetId) {
  if (!storage.isConfigured())
    throw new HttpError(
      503,
      "File storage is not configured.",
      "STORAGE_NOT_CONFIGURED",
    );
  const folderId = await assertFolderTarget(targetId || src.folderId);
  if ((await usedBytes()) + (src.size || 0) > STORAGE_LIMIT)
    throw new HttpError(
      413,
      `Not enough storage space left (limit ${formatBytes(STORAGE_LIMIT)}).`,
      "QUOTA_EXCEEDED",
    );
  const [stem, ext] = splitName(src.name);
  const base = folderId === src.folderId ? `${stem} - Copy${ext}` : src.name;
  const name = await uniqueName(
    "files",
    { folderId, trashed: { $ne: true } },
    base,
  );
  const storageKey = `files/${newId()}`;
  await storage.copyFile(src.storageKey, storageKey);
  const now = Date.now();
  const doc = {
    ...src,
    id: newId(),
    name,
    folderId,
    storageKey,
    favorite: false,
    createdAt: now,
    updatedAt: now,
    openedAt: null,
    recentAt: now,
    trashed: false,
    trashedAt: null,
    trashRoot: null,
  };
  delete doc._id;
  try {
    await col("files").insertOne({ ...doc });
  } catch (e) {
    await storage.deleteFile(storageKey).catch(() => {});
    throw e;
  }
  await logActivity("copied", name);
  return doc;
}
app.post(
  "/api/files/:id/copy",
  needStorage,
  ah(async (req, res) => {
    const f = await getFileDoc(req.params.id);
    res.json(pubFile(await copyFileDoc(f, str(req.body?.folderId))));
  }),
);

async function setFavorite(kind, id, value) {
  const c = kind === "file" ? "files" : "folders";
  const doc = kind === "file" ? await getFileDoc(id) : await getFolderDoc(id);
  const favorite = typeof value === "boolean" ? value : !doc.favorite;
  await col(c).updateOne({ id }, { $set: { favorite, updatedAt: Date.now() } });
  return { ...doc, favorite };
}
app.post(
  "/api/files/:id/favorite",
  ah(async (req, res) =>
    res.json(
      pubFile(await setFavorite("file", req.params.id, req.body?.favorite)),
    ),
  ),
);

async function trashFile(f) {
  const now = Date.now();
  await col("files").updateOne(
    { id: f.id },
    {
      $set: {
        trashed: true,
        trashedAt: now,
        trashRoot: null,
        trashedFromFolderId: f.folderId,
        updatedAt: now,
      },
    },
  );
  await logActivity("moved to trash", f.name);
}

/** Remove objects from IDrive, then their metadata. Returns the files that failed. */
async function purgeFiles(list) {
  const failed = [];
  const okIds = [];
  for (const f of list) {
    try {
      if (f.storageKey) await storage.deleteFile(f.storageKey);
      okIds.push(f.id);
    } catch (e) {
      console.error("Object delete failed:", f.storageKey, e.message);
      failed.push(f);
    }
  }
  if (okIds.length) {
    await col("files").deleteMany({ id: { $in: okIds } });
    await col("shares").deleteMany({ fileId: { $in: okIds } });
  }
  return { deleted: okIds.length, failed };
}

app.delete(
  "/api/files/:id",
  ah(async (req, res) => {
    const permanent = str(req.query.permanent) === "true";
    const f = await getFileDoc(req.params.id, { includeTrashed: permanent });
    if (!permanent) {
      await trashFile(f);
      return res.json({ ok: true, trashed: true });
    }
    const r = await purgeFiles([f]);
    if (r.failed.length)
      throw new HttpError(
        502,
        "Could not delete the file from storage. Nothing was removed; try again.",
        "STORAGE_ERROR",
      );
    await logActivity("deleted", f.name);
    res.json({ ok: true, deleted: true });
  }),
);

// ============================================================
// FOLDERS
// ============================================================
app.get(
  "/api/folders",
  ah(async (req, res) => {
    const q = req.query;
    const filter = {
      trashed: str(q.trashed) === "true" ? true : { $ne: true },
    };
    if (str(q.trashed) === "true") filter.trashRoot = null;
    if (str(q.all) !== "true" && str(q.parentId))
      filter.parentId = str(q.parentId);
    const list = await col("folders")
      .find(filter, NOPROJ)
      .collation(COLLATION)
      .sort({ name: 1 })
      .limit(2000)
      .toArray();
    res.json(list.map((f) => pubFolder(f)));
  }),
);

app.post(
  "/api/folders",
  ah(async (req, res) => {
    const name = cleanName(req.body?.name);
    if (!name)
      throw new HttpError(400, "Please enter a folder name.", "BAD_REQUEST");
    const parentId = await assertFolderTarget(
      str(req.body?.parentId) || "root",
    );
    if (await nameTaken("folders", { parentId, trashed: { $ne: true } }, name))
      throw new HttpError(
        409,
        "A folder with this name already exists here.",
        "DUPLICATE",
      );
    const now = Date.now();
    const folder = {
      id: newId(),
      name,
      parentId,
      favorite: false,
      trashed: false,
      trashedAt: null,
      trashRoot: null,
      createdAt: now,
      updatedAt: now,
    };
    await col("folders").insertOne({ ...folder });
    await logActivity("created", name);
    res.json(pubFolder(folder));
  }),
);

app.get(
  "/api/folders/:id/path",
  ah(async (req, res) => {
    const folder = await getFolderDoc(req.params.id, { includeTrashed: true });
    const map = await loadFolderMap();
    const chain = [];
    const seen = new Set();
    let cur = folder.id;
    while (cur && cur !== "root" && map.has(cur) && !seen.has(cur)) {
      seen.add(cur);
      chain.unshift({ id: cur, name: map.get(cur).name });
      cur = map.get(cur).parentId;
    }
    res.json([{ id: "root", name: "Home" }, ...chain]);
  }),
);

app.get(
  "/api/folders/:id/details",
  ah(async (req, res) => {
    const folder = await getFolderDoc(req.params.id, { includeTrashed: true });
    const map = await loadFolderMap();
    const ids = [folder.id, ...descendantIds(folder.id, [...map.values()])];
    const agg = await col("files")
      .aggregate([
        { $match: { folderId: { $in: ids } } },
        { $group: { _id: null, count: { $sum: 1 }, size: { $sum: "$size" } } },
      ])
      .toArray();
    res.json({
      ...pubFolder(folder, map),
      fileCount: agg[0]?.count || 0,
      totalSize: agg[0]?.size || 0,
      subfolders: ids.length - 1,
    });
  }),
);

async function renameFolderDoc(folder, rawName) {
  const name = cleanName(rawName);
  if (!name)
    throw new HttpError(400, "Please enter a folder name.", "BAD_REQUEST");
  if (
    await nameTaken(
      "folders",
      { parentId: folder.parentId, trashed: { $ne: true } },
      name,
      folder.id,
    )
  )
    throw new HttpError(
      409,
      "A folder with this name already exists here.",
      "DUPLICATE",
    );
  await col("folders").updateOne(
    { id: folder.id },
    { $set: { name, updatedAt: Date.now() } },
  );
  await logActivity("renamed", name);
  return { ...folder, name };
}
async function moveFolderDoc(folder, targetId) {
  const parentId = await assertFolderTarget(targetId || "root");
  const map = await loadFolderMap();
  if (isInsideOrSame(parentId, folder.id, map))
    throw new HttpError(
      400,
      "A folder cannot be moved into itself or one of its subfolders.",
      "BAD_MOVE",
    );
  if (parentId === folder.parentId) return folder;
  const name = await uniqueName(
    "folders",
    { parentId, trashed: { $ne: true } },
    folder.name,
    folder.id,
  );
  await col("folders").updateOne(
    { id: folder.id },
    { $set: { parentId, name, updatedAt: Date.now() } },
  );
  await logActivity("moved", name);
  return { ...folder, parentId, name };
}
app.patch(
  "/api/folders/:id",
  ah(async (req, res) => {
    let f = await getFolderDoc(req.params.id);
    const { name, parentId } = req.body || {};
    if (typeof name === "string") f = await renameFolderDoc(f, name);
    if (typeof parentId === "string") f = await moveFolderDoc(f, parentId);
    res.json(pubFolder(f));
  }),
);
app.post(
  "/api/folders/:id/move",
  ah(async (req, res) =>
    res.json(
      pubFolder(
        await moveFolderDoc(
          await getFolderDoc(req.params.id),
          str(req.body?.parentId) || str(req.body?.folderId) || "root",
        ),
      ),
    ),
  ),
);
app.post(
  "/api/folders/:id/favorite",
  ah(async (req, res) =>
    res.json(
      pubFolder(await setFavorite("folder", req.params.id, req.body?.favorite)),
    ),
  ),
);

/** Mark every non-trashed file/folder below `rootId` as trashed together with it. */
async function trashTreeContents(rootId) {
  const map = await loadFolderMap();
  const desc = descendantIds(rootId, [...map.values()]);
  const now = Date.now();
  const set = { $set: { trashed: true, trashedAt: now, trashRoot: rootId } };
  if (desc.length)
    await col("folders").updateMany(
      { id: { $in: desc }, trashed: { $ne: true } },
      set,
    );
  await col("files").updateMany(
    { folderId: { $in: [rootId, ...desc] }, trashed: { $ne: true } },
    set,
  );
}
async function trashFolder(folder) {
  const now = Date.now();
  await col("folders").updateOne(
    { id: folder.id },
    {
      $set: { trashed: true, trashedAt: now, trashRoot: null, updatedAt: now },
    },
  );
  await trashTreeContents(folder.id);
  await logActivity("moved to trash", folder.name);
}
async function purgeFolderTree(folder) {
  const map = await loadFolderMap();
  const ids = [folder.id, ...descendantIds(folder.id, [...map.values()])];
  const files = await col("files")
    .find({ folderId: { $in: ids } }, NOPROJ)
    .toArray();
  const r = await purgeFiles(files);
  if (r.failed.length)
    throw new HttpError(
      502,
      `Could not delete ${r.failed.length} file(s) from storage. The folder was kept so you can try again.`,
      "STORAGE_ERROR",
    );
  await col("folders").deleteMany({ id: { $in: ids } });
  await logActivity("deleted", folder.name);
}
app.delete(
  "/api/folders/:id",
  ah(async (req, res) => {
    const permanent = str(req.query.permanent) === "true";
    const folder = await getFolderDoc(req.params.id, {
      includeTrashed: permanent,
    });
    if (!permanent) {
      await trashFolder(folder);
      return res.json({ ok: true, trashed: true });
    }
    await purgeFolderTree(folder);
    res.json({ ok: true, deleted: true });
  }),
);

// ============================================================
// ZIP DOWNLOADS (streamed from IDrive; nothing is written to disk)
// ============================================================
function safeZipSegment(s) {
  return cleanName(s).replace(/^\.+/, "_") || "_";
}
async function streamZip(req, res, zipName, entries) {
  res.status(200);
  res.setHeader("Content-Type", "application/zip");
  res.setHeader(
    "Content-Disposition",
    contentDisposition("attachment", zipName),
  );
  res.setHeader("Cache-Control", "private, no-store");
  const archive = archiver("zip", { zlib: { level: 3 } });
  let aborted = false;
  let current = null;
  res.on("close", () => {
    if (!res.writableFinished) {
      aborted = true;
      archive.abort();
      current?.destroy?.();
    }
  });
  archive.on("warning", (e) => console.error("ZIP warning:", e.message));
  archive.on("error", (e) => {
    console.error("ZIP error:", e.message);
    res.destroy(e);
  });
  archive.pipe(res);

  const used = new Set();
  const missing = [];
  for (const entry of entries) {
    if (aborted) return;
    let entryName = entry.zipPath;
    for (let i = 1; used.has(entryName.toLowerCase()); i++) {
      const [stem, ext] = splitName(entry.zipPath);
      entryName = `${stem} (${i})${ext}`;
    }
    used.add(entryName.toLowerCase());
    try {
      const obj = await storage.getFile(entry.file.storageKey);
      current = obj.Body;
      await new Promise((resolve, reject) => {
        const onEntry = () => {
          archive.off("error", onErr);
          resolve();
        };
        const onErr = (e) => {
          archive.off("entry", onEntry);
          reject(e);
        };
        archive.once("entry", onEntry);
        archive.once("error", onErr);
        obj.Body.on("error", onErr);
        archive.append(obj.Body, { name: entryName });
      });
    } catch (e) {
      if (aborted) return;
      console.error("ZIP: skipped", entry.file.id, e.message);
      missing.push(entry.zipPath);
    }
  }
  if (missing.length)
    archive.append(
      `These files could not be read from storage and are not in this ZIP:\n\n${missing.join("\n")}\n`,
      { name: "_MISSING_FILES.txt" },
    );
  await archive.finalize();
}

async function collectFolderEntries(folderId, basePath, folderMap, out) {
  const children = [...folderMap.values()].filter(
    (f) => f.parentId === folderId && !f.trashed,
  );
  const files = await col("files")
    .find({ folderId, trashed: { $ne: true } }, NOPROJ)
    .sort({ name: 1 })
    .toArray();
  for (const f of files)
    if (f.storageKey)
      out.push({ file: f, zipPath: `${basePath}/${safeZipSegment(f.name)}` });
  for (const c of children)
    await collectFolderEntries(
      c.id,
      `${basePath}/${safeZipSegment(c.name)}`,
      folderMap,
      out,
    );
}

app.get(
  "/api/folders/:id/download",
  needStorage,
  ah(async (req, res) => {
    const folder = await getFolderDoc(req.params.id);
    const all = await col("folders").find({}, NOPROJ).toArray();
    const map = new Map(all.map((f) => [f.id, f]));
    const entries = [];
    await collectFolderEntries(
      folder.id,
      safeZipSegment(folder.name),
      map,
      entries,
    );
    await logActivity("downloaded", `${folder.name} (ZIP)`);
    await streamZip(req, res, `${folder.name}.zip`, entries);
  }),
);

// Selected files and/or folders as one ZIP. Sent as a normal form POST so the
// browser streams the download straight to disk (no big in-memory blob).
app.post(
  "/api/download-zip",
  needStorage,
  ah(async (req, res) => {
    let fileIds = [],
      folderIds = [];
    try {
      fileIds = JSON.parse(str(req.body?.files) || "[]");
      folderIds = JSON.parse(str(req.body?.folders) || "[]");
    } catch {
      throw new HttpError(400, "Invalid selection.", "BAD_REQUEST");
    }
    if (
      !Array.isArray(fileIds) ||
      !Array.isArray(folderIds) ||
      fileIds.length + folderIds.length === 0 ||
      fileIds.length + folderIds.length > 500
    )
      throw new HttpError(
        400,
        "Select between 1 and 500 items.",
        "BAD_REQUEST",
      );
    const entries = [];
    const files = await col("files")
      .find(
        { id: { $in: fileIds.filter(isId) }, trashed: { $ne: true } },
        NOPROJ,
      )
      .toArray();
    for (const f of files)
      if (f.storageKey)
        entries.push({ file: f, zipPath: safeZipSegment(f.name) });
    if (folderIds.length) {
      const all = await col("folders").find({}, NOPROJ).toArray();
      const map = new Map(all.map((f) => [f.id, f]));
      for (const id of folderIds.filter(isId)) {
        const folder = map.get(id);
        if (folder && !folder.trashed)
          await collectFolderEntries(
            id,
            safeZipSegment(folder.name),
            map,
            entries,
          );
      }
    }
    if (!entries.length)
      throw new HttpError(404, "Nothing to download.", "NOT_FOUND");
    await logActivity("downloaded", `${entries.length} files (ZIP)`);
    await streamZip(req, res, "myvault-download.zip", entries);
  }),
);

// ============================================================
// BULK ACTIONS (multi-select)
// ============================================================
app.post(
  "/api/bulk",
  ah(async (req, res) => {
    const {
      action,
      files = [],
      folders = [],
      folderId,
      value,
    } = req.body || {};
    if (!["trash", "favorite", "move", "copy"].includes(action))
      throw new HttpError(400, "Unknown action.", "BAD_REQUEST");
    if (
      !Array.isArray(files) ||
      !Array.isArray(folders) ||
      files.length + folders.length > 500
    )
      throw new HttpError(400, "Invalid selection.", "BAD_REQUEST");
    if (action === "copy" && !storage.isConfigured())
      throw new HttpError(
        503,
        "File storage is not configured.",
        "STORAGE_NOT_CONFIGURED",
      );
    const failed = [];
    let done = 0;
    const run = async (kind, id) => {
      try {
        if (kind === "file") {
          const f = await getFileDoc(id);
          if (action === "trash") await trashFile(f);
          else if (action === "favorite")
            await setFavorite("file", id, value === false ? false : true);
          else if (action === "move")
            await moveFileDoc(f, str(folderId) || "root");
          else if (action === "copy")
            await copyFileDoc(f, str(folderId) || f.folderId);
        } else {
          const f = await getFolderDoc(id);
          if (action === "trash") await trashFolder(f);
          else if (action === "favorite")
            await setFavorite("folder", id, value === false ? false : true);
          else if (action === "move")
            await moveFolderDoc(f, str(folderId) || "root");
          else if (action === "copy")
            throw new HttpError(
              400,
              "Folders cannot be copied yet.",
              "UNSUPPORTED",
            );
        }
        done++;
      } catch (e) {
        failed.push({
          id,
          error: e instanceof HttpError ? e.message : "Failed",
        });
        if (!(e instanceof HttpError))
          console.error("Bulk item failed:", e.message);
      }
    };
    for (const id of files.filter(isId)) await run("file", id);
    for (const id of folders.filter(isId)) await run("folder", id);
    res.json({ ok: failed.length === 0, done, failed });
  }),
);

// ============================================================
// SEARCH / FAVORITES
// ============================================================
app.get(
  "/api/search",
  ah(async (req, res) => {
    const q = str(req.query.q).trim().slice(0, 100);
    const type = str(req.query.type) || "all";
    if (!q) return res.json({ files: [], folders: [], total: 0 });
    const rx = new RegExp(escapeRegex(q), "i");
    const lower = q.toLowerCase().replace(/^\./, "");
    const filter = {
      trashed: { $ne: true },
      $or: [
        { name: rx },
        { mime: rx },
        ...(lower
          ? [{ ext: lower }, { category: lower }, { group: lower }]
          : []),
      ],
      ...typeFilter(type),
    };
    const limit = queryLimit(req.query.limit, 100, 300);
    const skip = querySkip(req.query.skip);
    const total = await col("files").countDocuments(filter);
    const files = await col("files")
      .find(filter, NOPROJ)
      .collation(COLLATION)
      .sort({ name: 1 })
      .skip(skip)
      .limit(limit)
      .toArray();
    const folders =
      skip === 0 && type === "all"
        ? await col("folders")
            .find({ trashed: { $ne: true }, name: rx }, NOPROJ)
            .collation(COLLATION)
            .sort({ name: 1 })
            .limit(50)
            .toArray()
        : [];
    const map = await loadFolderMap();
    res.json({
      files: files.map((f) => pubFile(f, map)),
      folders: folders.map((f) => pubFolder(f, map)),
      total,
    });
  }),
);

app.get(
  "/api/favorites",
  ah(async (req, res) => {
    const [files, folders] = await Promise.all([
      col("files")
        .find({ favorite: true, trashed: { $ne: true } }, NOPROJ)
        .collation(COLLATION)
        .sort({ name: 1 })
        .limit(500)
        .toArray(),
      col("folders")
        .find({ favorite: true, trashed: { $ne: true } }, NOPROJ)
        .collation(COLLATION)
        .sort({ name: 1 })
        .limit(500)
        .toArray(),
    ]);
    res.json({
      files: await decorateFiles(files),
      folders: await decorateFolders(folders),
    });
  }),
);

// ============================================================
// TRASH
// ============================================================
app.get(
  "/api/trash",
  ah(async (req, res) => {
    const [files, folders] = await Promise.all([
      col("files")
        .find({ trashed: true, trashRoot: null }, NOPROJ)
        .sort({ trashedAt: -1 })
        .limit(1000)
        .toArray(),
      col("folders")
        .find({ trashed: true, trashRoot: null }, NOPROJ)
        .sort({ trashedAt: -1 })
        .limit(1000)
        .toArray(),
    ]);
    const map = await loadFolderMap();
    res.json({
      files: files.map((f) => ({
        ...pubFile(f, map),
        location: pathNames(f.trashedFromFolderId || f.folderId || "root", map),
      })),
      folders: folders.map((f) => pubFolder(f, map)),
    });
  }),
);

app.post(
  "/api/trash/:id/restore",
  ah(async (req, res) => {
    const id = req.params.id;
    if (!isId(id)) throw new HttpError(404, "Item not found", "NOT_FOUND");
    const file = await col("files").findOne({ id, trashed: true }, NOPROJ);
    if (file) {
      let folderId = file.folderId || "root";
      if (
        folderId !== "root" &&
        !(await col("folders").findOne(
          { id: folderId, trashed: { $ne: true } },
          { projection: { _id: 1 } },
        ))
      )
        folderId = "root";
      const name = await uniqueName(
        "files",
        { folderId, trashed: { $ne: true } },
        file.name,
        file.id,
      );
      await col("files").updateOne(
        { id },
        {
          $set: { trashed: false, folderId, name, updatedAt: Date.now() },
          $unset: { trashedAt: "", trashRoot: "", trashedFromFolderId: "" },
        },
      );
      await logActivity("restored", name);
      return res.json({ ok: true, restored: true, type: "file" });
    }
    const folder = await col("folders").findOne({ id, trashed: true }, NOPROJ);
    if (folder) {
      let parentId = folder.parentId || "root";
      if (
        parentId !== "root" &&
        !(await col("folders").findOne(
          { id: parentId, trashed: { $ne: true } },
          { projection: { _id: 1 } },
        ))
      )
        parentId = "root";
      const name = await uniqueName(
        "folders",
        { parentId, trashed: { $ne: true } },
        folder.name,
        folder.id,
      );
      await col("folders").updateOne(
        { id },
        {
          $set: { trashed: false, parentId, name, updatedAt: Date.now() },
          $unset: { trashedAt: "", trashRoot: "" },
        },
      );
      // Restore everything that was trashed together with this folder.
      await col("folders").updateMany(
        { trashRoot: id },
        { $set: { trashed: false }, $unset: { trashedAt: "", trashRoot: "" } },
      );
      await col("files").updateMany(
        { trashRoot: id },
        { $set: { trashed: false }, $unset: { trashedAt: "", trashRoot: "" } },
      );
      await logActivity("restored", name);
      return res.json({ ok: true, restored: true, type: "folder" });
    }
    throw new HttpError(404, "Item not found in Trash", "NOT_FOUND");
  }),
);

app.delete(
  "/api/trash/:id/permanent",
  ah(async (req, res) => {
    const id = req.params.id;
    if (!isId(id)) throw new HttpError(404, "Item not found", "NOT_FOUND");
    const file = await col("files").findOne({ id, trashed: true }, NOPROJ);
    if (file) {
      const r = await purgeFiles([file]);
      if (r.failed.length)
        throw new HttpError(
          502,
          "Could not delete the file from storage. Nothing was removed; try again.",
          "STORAGE_ERROR",
        );
      await logActivity("deleted", file.name);
      return res.json({ ok: true, deleted: true });
    }
    const folder = await col("folders").findOne({ id, trashed: true }, NOPROJ);
    if (folder) {
      await purgeFolderTree(folder);
      return res.json({ ok: true, deleted: true });
    }
    throw new HttpError(404, "Item not found in Trash", "NOT_FOUND");
  }),
);

app.delete(
  "/api/trash",
  ah(async (req, res) => {
    const files = await col("files").find({ trashed: true }, NOPROJ).toArray();
    const r = await purgeFiles(files);
    if (r.failed.length)
      throw new HttpError(
        502,
        `Could not delete ${r.failed.length} file(s) from storage. They were kept; try again.`,
        "STORAGE_ERROR",
      );
    await col("folders").deleteMany({ trashed: true });
    await logActivity("emptied", "Trash");
    res.json({ ok: true, deleted: r.deleted });
  }),
);

// ============================================================
// SHARING (owner side)
// ============================================================
app.post(
  "/api/share",
  ah(async (req, res) => {
    const {
      fileId,
      expiresInHours,
      permission = "both",
      password,
      maxDownloads,
    } = req.body || {};
    const f = await getFileDoc(str(fileId));
    const hours = Number(expiresInHours) || 24;
    if (![1, 6, 24, 168].includes(hours))
      throw new HttpError(
        400,
        "Choose 1 hour, 6 hours, 24 hours or 7 days.",
        "BAD_REQUEST",
      );
    if (!PERMISSIONS.includes(permission))
      throw new HttpError(400, "Invalid permission.", "BAD_REQUEST");
    const pw = str(password);
    if (pw && (pw.length < 4 || pw.length > 128))
      throw new HttpError(
        400,
        "Share password must be 4–128 characters.",
        "BAD_REQUEST",
      );
    let max = null;
    if (
      maxDownloads !== undefined &&
      maxDownloads !== null &&
      maxDownloads !== ""
    ) {
      max = parseInt(maxDownloads, 10);
      if (!Number.isInteger(max) || max < 1 || max > 100000)
        throw new HttpError(
          400,
          "Download limit must be a positive number.",
          "BAD_REQUEST",
        );
    }
    const now = Date.now();
    const share = {
      id: newId(),
      token: crypto.randomBytes(24).toString("hex"),
      fileId: f.id,
      fileName: f.name,
      permission,
      expires: now + hours * 3600 * 1000,
      expiresAtDate: new Date(now + hours * 3600 * 1000),
      createdAt: now,
      passwordHash: pw ? hashPassword(pw) : null,
      maxDownloads: max,
      downloads: 0,
      views: 0,
    };
    await col("shares").insertOne({ ...share });
    await logActivity("shared", f.name);
    res.json(pubShare(share));
  }),
);

app.get(
  "/api/share",
  ah(async (req, res) => {
    const list = await col("shares")
      .find({}, NOPROJ)
      .sort({ createdAt: -1 })
      .limit(500)
      .toArray();
    res.json(list.map(pubShare));
  }),
);

app.delete(
  "/api/share/:id",
  ah(async (req, res) => {
    const key = req.params.id;
    const r = await col("shares").findOneAndDelete({
      $or: [{ id: key }, { token: key }],
    });
    if (!r) throw new HttpError(404, "Share link not found.", "NOT_FOUND");
    await logActivity("revoked share", r.fileName || "");
    res.json({ ok: true });
  }),
);

// ============================================================
// STORAGE / STATS / ACTIVITY / EXPORT
// ============================================================
const GROUP_KEYS = [
  "documents",
  "images",
  "videos",
  "audio",
  "archives",
  "code",
  "cad",
  "other",
];

app.get(
  "/api/storage",
  ah(async (req, res) => {
    const rows = await col("files")
      .aggregate([
        {
          $group: {
            _id: { g: "$group", t: "$trashed" },
            size: { $sum: "$size" },
            count: { $sum: 1 },
          },
        },
      ])
      .toArray();
    const breakdown = Object.fromEntries(GROUP_KEYS.map((k) => [k, 0]));
    const counts = Object.fromEntries(GROUP_KEYS.map((k) => [k, 0]));
    let used = 0,
      trashed = 0,
      fileCount = 0;
    for (const r of rows) {
      const g = GROUP_KEYS.includes(r._id.g) ? r._id.g : "other";
      breakdown[g] += r.size;
      counts[g] += r.count;
      used += r.size;
      fileCount += r.count;
      if (r._id.t) trashed += r.size;
    }
    res.json({
      used,
      trashed,
      limit: STORAGE_LIMIT,
      available: Math.max(0, STORAGE_LIMIT - used),
      fileCount,
      breakdown,
      counts,
    });
  }),
);

app.get(
  "/api/storage/largest-files",
  ah(async (req, res) => {
    const list = await col("files")
      .find({ trashed: { $ne: true } }, NOPROJ)
      .sort({ size: -1 })
      .limit(queryLimit(req.query.limit, 10, 50))
      .toArray();
    res.json(await decorateFiles(list));
  }),
);

// Detect metadata/object mismatches (reads only; changes nothing).
app.get(
  "/api/storage/check",
  needStorage,
  ah(async (req, res) => {
    const limit = queryLimit(req.query.limit, 100, 200);
    const skip = querySkip(req.query.skip);
    const total = await col("files").countDocuments({});
    const list = await col("files")
      .find({}, NOPROJ)
      .sort({ createdAt: 1 })
      .skip(skip)
      .limit(limit)
      .toArray();
    const missing = [],
      mismatched = [],
      errors = [];
    let i = 0;
    const worker = async () => {
      while (i < list.length) {
        const f = list[i++];
        try {
          const head = f.storageKey
            ? await storage.headFile(f.storageKey)
            : null;
          if (!head) missing.push({ id: f.id, name: f.name });
          else if (head.ContentLength !== f.size)
            mismatched.push({
              id: f.id,
              name: f.name,
              expected: f.size,
              actual: head.ContentLength,
            });
        } catch {
          errors.push({ id: f.id, name: f.name });
        }
      }
    };
    await Promise.all([worker(), worker(), worker(), worker(), worker()]);
    res.json({
      total,
      checked: list.length,
      next: skip + list.length < total ? skip + list.length : null,
      missing,
      mismatched,
      errors,
    });
  }),
);

app.get(
  "/api/stats",
  ah(async (req, res) => {
    const live = { trashed: { $ne: true } };
    const week = Date.now() - 7 * 86400000;
    const [files, folders, favFiles, favFolders, recent, activity, used] =
      await Promise.all([
        col("files").countDocuments(live),
        col("folders").countDocuments(live),
        col("files").countDocuments({ ...live, favorite: true }),
        col("folders").countDocuments({ ...live, favorite: true }),
        col("files").countDocuments({ ...live, createdAt: { $gte: week } }),
        col("activity").estimatedDocumentCount(),
        usedBytes(),
      ]);
    res.json({
      files,
      folders,
      favorites: favFiles + favFolders,
      storage: used,
      storageLimit: STORAGE_LIMIT,
      recent,
      activity,
    });
  }),
);

app.get(
  "/api/activity",
  ah(async (req, res) => {
    const filter = {};
    if (str(req.query.action))
      filter.action = str(req.query.action).slice(0, 40);
    const from = Date.parse(str(req.query.from)),
      to = Date.parse(str(req.query.to));
    if (Number.isFinite(from) || Number.isFinite(to)) {
      filter.ts = {};
      if (Number.isFinite(from)) filter.ts.$gte = from;
      if (Number.isFinite(to)) filter.ts.$lte = to + 86400000;
    }
    const list = await col("activity")
      .find(filter, NOPROJ)
      .sort({ ts: -1 })
      .skip(querySkip(req.query.skip))
      .limit(queryLimit(req.query.limit, 100, 500))
      .toArray();
    res.json(list);
  }),
);

// Metadata backup (JSON). Contains storage keys so the vault can be rebuilt.
app.get(
  "/api/export/metadata",
  ah(async (req, res) => {
    const [files, folders, shares, activity] = await Promise.all([
      col("files").find({}, NOPROJ).toArray(),
      col("folders").find({}, NOPROJ).toArray(),
      col("shares")
        .find({}, { projection: { _id: 0, passwordHash: 0 } })
        .toArray(),
      col("activity").find({}, NOPROJ).sort({ ts: -1 }).limit(20000).toArray(),
    ]);
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      contentDisposition(
        "attachment",
        `myvault-metadata-${new Date().toISOString().slice(0, 10)}.json`,
      ),
    );
    await logActivity("exported", "metadata backup");
    res.send(
      JSON.stringify(
        {
          app: "MyVault",
          exportedAt: new Date().toISOString(),
          version: 1,
          files,
          folders,
          shares,
          activity,
        },
        null,
        2,
      ),
    );
  }),
);

app.use("/api", (req, res) => res.status(404).json({ error: "Not found" }));
app.use((req, res) => res.status(404).type("text").send("Not found"));

// ============================================================
// ERROR HANDLING — friendly messages, no stack traces or secrets
// ============================================================
app.use((err, req, res, next) => {
  if (res.headersSent) {
    res.destroy(err);
    return;
  }
  let status = 500;
  let body = {
    error: "Something went wrong. Please try again.",
    code: "SERVER_ERROR",
  };
  if (err instanceof HttpError) {
    status = err.status;
    body = { error: err.message, code: err.code, ...(err.extra || {}) };
  } else if (err instanceof multer.MulterError) {
    status = err.code === "LIMIT_FILE_SIZE" ? 413 : 400;
    body = {
      error:
        err.code === "LIMIT_FILE_SIZE"
          ? `This file is larger than the ${formatBytes(MAX_FILE_SIZE)} per-file limit.`
          : "The upload could not be processed.",
      code: err.code === "LIMIT_FILE_SIZE" ? "FILE_TOO_LARGE" : "UPLOAD_ERROR",
    };
  } else if (
    err.type === "entity.parse.failed" ||
    err.type === "entity.too.large"
  ) {
    status = 400;
    body = { error: "Invalid request.", code: "BAD_REQUEST" };
  } else if (/^Mongo/.test(err.name || "")) {
    status = 503;
    body = { error: DB_MESSAGE(), code: "DB_UNAVAILABLE" };
    console.error("MongoDB error:", err.message);
  } else if (err.code === "STORAGE_NOT_CONFIGURED") {
    status = 503;
    body = {
      error: "File storage (IDrive e2) is not configured.",
      code: "STORAGE_NOT_CONFIGURED",
    };
  } else if (err.$metadata || err.$fault) {
    status = 502;
    body = {
      error: "File storage did not respond correctly. Please try again.",
      code: "STORAGE_ERROR",
    };
    console.error("Storage error:", err.name, err.message);
  } else {
    console.error("Unhandled error:", err);
  }
  if (req.path.startsWith("/s/"))
    return sharePageError(res, new HttpError(status, body.error));
  res.status(status).json(body);
});

// ============================================================
// START
// ============================================================
process.on("unhandledRejection", (reason) =>
  console.error("Unhandled rejection:", reason),
);
process.on("uncaughtException", (error) => {
  console.error("Uncaught exception:", error);
  process.exit(1);
});

function start() {
  const server = app.listen(PORT, () => {
    console.log(`MyVault running on http://localhost:${PORT}`);
    if (!IS_PROD) {
      for (const list of Object.values(os.networkInterfaces()))
        for (const i of list || [])
          if (i.family === "IPv4" && !i.internal)
            console.log(`  On your Wi-Fi network: http://${i.address}:${PORT}`);
    }
    if (!storage.isConfigured())
      console.warn(
        `⚠️  IDrive e2 not configured (missing: ${storage.missingConfig().join(", ")}).`,
      );
    if (!MONGODB_URI)
      console.warn(
        "⚠️  MONGODB_URI is not set. Login page works, but files cannot be listed or saved.",
      );
  });
  connectDb();
  const shutdown = async () => {
    server.close();
    try {
      await mongoClient?.close();
    } catch {}
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
  return server;
}

if (require.main === module) start();

module.exports = {
  app,
  start,
  connectDb,
  importLegacyMetadata,
  getDb: () => db,
};
