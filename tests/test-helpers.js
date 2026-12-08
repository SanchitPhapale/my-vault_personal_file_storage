// Tests for the pure helper functions in server.js (no database or network needed).
// Run with:  node --test tests/
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const crypto = require("crypto");

// Load only the block between the PURE-HELPERS markers so the test does not
// need Express, MongoDB or IDrive.
const src = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
const block = src.slice(
  src.indexOf("// <<PURE-HELPERS-START>>"),
  src.indexOf("// <<PURE-HELPERS-END>>"),
);
const ctx = { crypto, Buffer, console };
vm.createContext(ctx);
vm.runInContext(
  block +
    "\nthis.H = { extOf, cleanName, fixLatin1, classify, decideMime, sniffMime, previewKindFor, contentDisposition, splitName, pathNames, descendantIds, isInsideOrSame, hashPassword, verifyPassword, escapeHtml, formatBytes, CATEGORY_TO_GROUP };",
  ctx,
);
const H = ctx.H;

test("extOf handles odd names", () => {
  assert.equal(H.extOf("report.PDF"), "pdf");
  assert.equal(H.extOf("noextension"), "");
  assert.equal(H.extOf("archive.tar.gz"), "gz");
  assert.equal(H.extOf("trailingdot."), "");
  assert.equal(H.extOf("a.<img src=x>"), "imgsrcx");
});

test("cleanName removes path separators and control characters", () => {
  assert.equal(H.cleanName("../../etc/passwd"), ".._.._etc_passwd");
  assert.equal(H.cleanName("a\u0000b\nc.txt"), "abc.txt");
  assert.equal(H.cleanName("  .. "), "");
  assert.equal(H.cleanName("x".repeat(400) + ".pdf").length, 255);
  assert.ok(H.cleanName("x".repeat(400) + ".pdf").endsWith(".pdf"));
});

test("fixLatin1 repairs UTF-8 names decoded as latin1", () => {
  const mangled = Buffer.from("résumé.pdf", "utf8").toString("latin1");
  assert.equal(H.fixLatin1(mangled), "résumé.pdf");
  assert.equal(H.fixLatin1("plain.txt"), "plain.txt");
  assert.equal(H.fixLatin1("日本語.txt"), "日本語.txt");
});

test("unknown and missing extensions are classified as other (never rejected)", () => {
  assert.equal(H.classify("xyz123", "a.xyz123").category, "other");
  assert.equal(H.classify("", "README").group, "other");
  assert.equal(H.classify("step", "part.step").group, "cad");
  assert.equal(H.classify("stl", "part.stl").group, "cad");
  assert.equal(H.classify("docx", "a.docx").group, "documents");
  assert.equal(H.classify("pdf", "a.pdf").category, "pdf");
  assert.equal(H.classify("py", "a.py").group, "code");
  assert.equal(H.classify("", "Dockerfile").group, "code");
});

test(".ts and .key are disambiguated by content", () => {
  const tsVideo = Buffer.alloc(400);
  tsVideo[0] = 0x47;
  tsVideo[188] = 0x47;
  assert.equal(H.classify("ts", "a.ts", tsVideo).category, "videos");
  assert.equal(
    H.classify("ts", "a.ts", Buffer.from("const a: number = 1;")).category,
    "code",
  );
  assert.equal(
    H.classify("key", "a.key", Buffer.from("-----BEGIN PRIVATE KEY-----"))
      .category,
    "certificates",
  );
  assert.equal(
    H.classify("key", "a.key", Buffer.from("PK\x03\x04")).category,
    "presentations",
  );
});

test("MIME comes from content, then extension, never from risky client hints", () => {
  const png = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0,
  ]);
  assert.equal(H.decideMime("txt", png, "text/plain"), "image/png");
  assert.equal(
    H.decideMime("docx", Buffer.from("PK\x03\x04abcd"), ""),
    H.decideMime("docx", Buffer.alloc(0), ""),
  );
  assert.equal(
    H.decideMime("weird", Buffer.from("hello world!"), "text/html"),
    "application/octet-stream",
  );
  assert.equal(
    H.decideMime("weird", Buffer.from("hello world!"), "application/x-step"),
    "application/x-step",
  );
  assert.equal(
    H.decideMime("", Buffer.alloc(0), ""),
    "application/octet-stream",
  );
});

test("preview is only offered for safe, known kinds", () => {
  assert.equal(H.previewKindFor("png"), "image");
  assert.equal(H.previewKindFor("pdf"), "pdf");
  assert.equal(H.previewKindFor("svg"), "svg");
  assert.equal(H.previewKindFor("mp4"), "video");
  assert.equal(H.previewKindFor("py"), "text");
  assert.equal(H.previewKindFor("html"), "text"); // shown as plain text, never rendered
  assert.equal(H.previewKindFor("docx"), null);
  assert.equal(H.previewKindFor("step"), null);
  assert.equal(H.previewKindFor(""), null);
  assert.equal(H.previewKindFor("ts", "video/mp2t"), null);
});

test("Content-Disposition cannot be header-injected", () => {
  const h = H.contentDisposition("attachment", 'evil"\r\nSet-Cookie: x=1.pdf');
  assert.ok(!/[\r\n]/.test(h));
  assert.ok(h.startsWith("attachment; filename="));
  assert.ok(h.includes("filename*=UTF-8''"));
});

test("folder cycle detection and descendants", () => {
  const folders = [
    { id: "a", name: "A", parentId: "root" },
    { id: "b", name: "B", parentId: "a" },
    { id: "c", name: "C", parentId: "b" },
    { id: "d", name: "D", parentId: "root" },
  ];
  const map = new Map(folders.map((f) => [f.id, f]));
  assert.deepEqual([...H.descendantIds("a", folders)].sort(), ["b", "c"]);
  assert.equal(H.isInsideOrSame("c", "a", map), true);
  assert.equal(H.isInsideOrSame("a", "a", map), true);
  assert.equal(H.isInsideOrSame("d", "a", map), false);
  assert.equal(H.isInsideOrSame("root", "a", map), false);
  assert.equal(H.pathNames("c", map), "Home / A / B / C");
  assert.equal(H.pathNames("root", map), "Home");
});

test("share passwords are hashed and verified", () => {
  const stored = H.hashPassword("secret-pw");
  assert.ok(!stored.includes("secret-pw"));
  assert.equal(H.verifyPassword("secret-pw", stored), true);
  assert.equal(H.verifyPassword("wrong", stored), false);
  assert.equal(H.verifyPassword("", stored), false);
  assert.equal(H.verifyPassword("x", null), false);
});

test("splitName and escapeHtml", () => {
  assert.deepEqual(H.splitName("a.b.pdf"), ["a.b", ".pdf"]);
  assert.deepEqual(H.splitName("README"), ["README", ""]);
  assert.deepEqual(H.splitName(".env"), [".env", ""]);
  assert.equal(
    H.escapeHtml('<a href="x">&\''),
    "&lt;a href=&quot;x&quot;&gt;&amp;&#39;",
  );
  assert.equal(H.formatBytes(1536), "1.5 KB");
});
