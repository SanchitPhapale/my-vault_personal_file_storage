// End-to-end API test against a RUNNING MyVault (real MongoDB + IDrive).
//   1) npm start      (in one Command Prompt window)
//   2) npm run test:e2e   (in another)
// Set BASE_URL / VAULT_PASSWORD if you changed them. It cleans up after itself.
require("dotenv").config();
const crypto = require("crypto");
const assert = require("assert");

const BASE =
  process.env.BASE_URL || `http://localhost:${process.env.PORT || 3000}`;
const PASSWORD = process.env.VAULT_PASSWORD || "12345";
let cookie = "",
  csrf = "",
  failed = 0,
  passed = 0;

async function call(method, url, { json, form, headers = {}, raw } = {}) {
  const h = { ...headers };
  if (cookie) h.cookie = cookie;
  if (csrf && method !== "GET") h["x-csrf-token"] = csrf;
  let body;
  if (json !== undefined) {
    h["content-type"] = "application/json";
    body = JSON.stringify(json);
  }
  if (form) body = form;
  const res = await fetch(BASE + url, {
    method,
    headers: h,
    body,
    redirect: "manual",
  });
  const set = res.headers.get("set-cookie");
  if (set) cookie = set.split(";")[0];
  if (raw) return res;
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  return { status: res.status, data, headers: res.headers };
}
const test = async (name, fn) => {
  try {
    await fn();
    passed++;
    console.log("  ✅", name);
  } catch (e) {
    failed++;
    console.log("  ❌", name, "-", e.message);
  }
};
async function upload(name, buf, folderId = "root", extra = {}) {
  const fd = new FormData();
  fd.append("folderId", folderId);
  fd.append("name", name);
  for (const [k, v] of Object.entries(extra)) fd.append(k, v);
  fd.append("files", new Blob([buf]), name);
  return call("POST", "/api/files/upload", { form: fd });
}
async function download(id) {
  const res = await call("GET", `/api/files/${id}/download`, { raw: true });
  return Buffer.from(await res.arrayBuffer());
}

(async () => {
  console.log("Testing", BASE);
  await test("health responds without secrets", async () => {
    const r = await call("GET", "/api/health");
    assert.equal(r.status, 200);
    assert(!JSON.stringify(r.data).match(/key|secret|password/i));
  });
  await test("private source files are NOT served", async () => {
    for (const p of ["/server.js", "/.env", "/package.json", "/idrive.js"]) {
      const r = await call("GET", p, { raw: true });
      assert.notEqual(r.status, 200, p);
    }
  });
  await test("API refuses unauthenticated access", async () => {
    assert.equal((await call("GET", "/api/files")).status, 401);
  });
  await test("wrong password is rejected", async () => {
    assert.equal(
      (
        await call("POST", "/api/auth/login", {
          json: { password: "definitely-wrong" },
        })
      ).status,
      401,
    );
  });
  await test("correct password logs in (HTTP-only cookie + csrf token)", async () => {
    const r = await call("POST", "/api/auth/login", {
      json: { password: PASSWORD },
    });
    assert.equal(r.status, 200);
    assert(r.data.expires > Date.now() + 23 * 3600 * 1000, "24h session");
    assert(/HttpOnly/i.test(r.headers.get("set-cookie") || ""));
    csrf = r.data.csrf;
  });
  await test("state-changing request without CSRF token is refused", async () => {
    const saved = csrf;
    csrf = "";
    const r = await call("POST", "/api/folders", { json: { name: "nope" } });
    csrf = saved;
    assert.equal(r.status, 403);
  });

  const tag = crypto.randomBytes(3).toString("hex");
  const folders = {};
  await test("create nested folders", async () => {
    const a = await call("POST", "/api/folders", {
      json: { name: `E2E-${tag}` },
    });
    assert.equal(a.status, 200);
    folders.a = a.data.id;
    const b = await call("POST", "/api/folders", {
      json: { name: "Inner", parentId: folders.a },
    });
    assert.equal(b.status, 200);
    folders.b = b.data.id;
    const dup = await call("POST", "/api/folders", {
      json: { name: "Inner", parentId: folders.a },
    });
    assert.equal(dup.status, 409);
  });
  await test("cannot move a folder into its own subfolder", async () => {
    const r = await call("POST", `/api/folders/${folders.a}/move`, {
      json: { parentId: folders.b },
    });
    assert.equal(r.status, 400);
  });

  // Universal upload: many formats, unknown extension, no extension, random binary.
  const samples = {
    "doc.pdf": Buffer.concat([
      Buffer.from("%PDF-1.4\n"),
      crypto.randomBytes(2000),
    ]),
    "report.docx": Buffer.concat([
      Buffer.from("PK\x03\x04"),
      crypto.randomBytes(3000),
    ]),
    "photo.jpg": Buffer.concat([
      Buffer.from([0xff, 0xd8, 0xff, 0xe0]),
      crypto.randomBytes(3000),
    ]),
    "image.png": Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      crypto.randomBytes(3000),
    ]),
    "clip.mp4": Buffer.concat([
      Buffer.from([0, 0, 0, 0x18]),
      Buffer.from("ftypmp42"),
      crypto.randomBytes(5000),
    ]),
    "song.mp3": Buffer.concat([Buffer.from("ID3"), crypto.randomBytes(4000)]),
    "bundle.zip": Buffer.concat([
      Buffer.from("PK\x03\x04"),
      crypto.randomBytes(3000),
    ]),
    "app.js": Buffer.from("console.log('hi');\n"),
    "tool.py": Buffer.from("print('hi')\n"),
    "bracket.step": Buffer.from(
      "ISO-10303-21;\nHEADER;\nENDSEC;\nEND-ISO-10303-21;\n",
    ),
    "mystery.qzx9": crypto.randomBytes(7777),
    NOEXTENSION: crypto.randomBytes(1234),
    "raw.bin": crypto.randomBytes(100000),
    "empty.txt": Buffer.alloc(0),
    "日本語 résumé.txt": Buffer.from("unicode name"),
  };
  const ids = {};
  for (const [name, buf] of Object.entries(samples)) {
    await test(`upload + download byte-identical: ${name}`, async () => {
      const r = await upload(name, buf, folders.a);
      assert.equal(r.status, 200, JSON.stringify(r.data));
      assert.equal(r.data.name, name);
      assert.equal(r.data.size, buf.length);
      assert(!("storageKey" in r.data), "storage key must not leak");
      ids[name] = r.data.id;
      assert(
        Buffer.compare(await download(r.data.id), buf) === 0,
        "content differs",
      );
    });
  }
  await test("unknown extension stored as 'other'", async () => {
    const r = await call("GET", `/api/files/${ids["mystery.qzx9"]}`);
    assert.equal(r.data.group, "other");
    assert.equal(r.data.mime, "application/octet-stream");
  });
  await test("STEP file is classified as CAD", async () => {
    assert.equal(
      (await call("GET", `/api/files/${ids["bracket.step"]}`)).data.group,
      "cad",
    );
  });
  await test("duplicate name returns 409, keep-both and replace work", async () => {
    const dup = await upload("app.js", Buffer.from("x"), folders.a);
    assert.equal(dup.status, 409);
    assert.equal(dup.data.code, "DUPLICATE");
    const both = await upload("app.js", Buffer.from("second"), folders.a, {
      onConflict: "keep-both",
    });
    assert.equal(both.status, 200);
    assert.equal(both.data.name, "app (1).js");
    const rep = await upload("app.js", Buffer.from("replaced!"), folders.a, {
      onConflict: "replace",
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.data.id, ids["app.js"]);
    assert.equal((await download(ids["app.js"])).toString(), "replaced!");
    ids.both = both.data.id;
  });
  await test("preview: images inline, html/docx refused, text served as text/plain", async () => {
    const img = await call("GET", `/api/files/${ids["image.png"]}/preview`, {
      raw: true,
    });
    assert.equal(img.status, 200);
    assert.equal(img.headers.get("content-type"), "image/png");
    const txt = await call("GET", `/api/files/${ids["tool.py"]}/preview`, {
      raw: true,
    });
    assert(/text\/plain/.test(txt.headers.get("content-type")));
    const docx = await call("GET", `/api/files/${ids["report.docx"]}/preview`, {
      raw: true,
    });
    assert.equal(docx.status, 415);
  });
  await test("rename, favorite, copy, move", async () => {
    const r = await call("PATCH", `/api/files/${ids["tool.py"]}`, {
      json: { name: "tool2.py" },
    });
    assert.equal(r.data.name, "tool2.py");
    assert.equal(
      (
        await call(
          "POST",
          `/api/files/${ids["tool2.py"] || ids["tool.py"]}/favorite`,
          { json: {} },
        )
      ).data.favorite,
      true,
    );
    const c = await call("POST", `/api/files/${ids["tool.py"]}/copy`, {
      json: {},
    });
    assert.equal(c.status, 200);
    assert.notEqual(c.data.id, ids["tool.py"]);
    assert.equal((await download(c.data.id)).toString(), "print('hi')\n");
    const m = await call("POST", `/api/files/${c.data.id}/move`, {
      json: { folderId: folders.b },
    });
    assert.equal(m.data.folderId, folders.b);
  });
  await test("search finds by name, extension, category and in nested folders", async () => {
    assert((await call("GET", `/api/search?q=tool2`)).data.files.length >= 1);
    assert(
      (await call("GET", `/api/search?q=step`)).data.files.some(
        (f) => f.name === "bracket.step",
      ),
    );
    assert(
      (await call("GET", `/api/search?q=cad`)).data.files.some(
        (f) => f.name === "bracket.step",
      ),
    );
    assert(
      (await call("GET", `/api/search?q=Inner`)).data.folders.some(
        (f) => f.id === folders.b,
      ),
    );
  });
  await test("folder ZIP streams all nested files", async () => {
    const res = await call("GET", `/api/folders/${folders.a}/download`, {
      raw: true,
    });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf.slice(0, 2).toString(), "PK");
    assert(buf.length > 100000, "zip should contain the uploaded data");
  });
  await test("share link: password, permission, revoke", async () => {
    const s = await call("POST", "/api/share", {
      json: {
        fileId: ids["raw.bin"],
        expiresInHours: 1,
        permission: "download",
        password: "pw1234",
      },
    });
    assert.equal(s.status, 200);
    assert(s.data.hasPassword);
    assert(!("passwordHash" in s.data));
    const bad = await fetch(`${BASE}/s/${s.data.token}/download`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "password=wrong",
    });
    assert.equal(bad.status, 401);
    const ok = await fetch(`${BASE}/s/${s.data.token}/download`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "password=pw1234",
    });
    assert.equal(ok.status, 200);
    assert.equal(
      Buffer.compare(Buffer.from(await ok.arrayBuffer()), samples["raw.bin"]),
      0,
    );
    const view = await fetch(`${BASE}/s/${s.data.token}/view`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "password=pw1234",
    });
    assert.equal(view.status, 403, "download-only link must not allow view");
    assert.equal((await call("DELETE", `/api/share/${s.data.id}`)).status, 200);
    const gone = await fetch(`${BASE}/s/${s.data.token}`);
    assert.equal(gone.status, 404);
  });
  await test("trash, restore, permanent delete (object really removed)", async () => {
    const id = ids["NOEXTENSION"];
    assert.equal((await call("DELETE", `/api/files/${id}`)).data.trashed, true);
    assert.equal(
      (await call("GET", `/api/files/${id}/download`, { raw: true })).status,
      404,
    );
    assert(
      (await call("GET", "/api/trash")).data.files.some((f) => f.id === id),
    );
    assert.equal((await call("POST", `/api/trash/${id}/restore`)).status, 200);
    assert.equal((await download(id)).length, 1234);
    await call("DELETE", `/api/files/${id}`);
    assert.equal(
      (await call("DELETE", `/api/trash/${id}/permanent`)).status,
      200,
    );
    assert.equal((await call("GET", `/api/files/${id}`)).status, 404);
  });
  await test("folder trash cascades and restores with its contents", async () => {
    assert.equal(
      (await call("DELETE", `/api/folders/${folders.a}`)).data.trashed,
      true,
    );
    assert.equal(
      (await call("GET", `/api/files?folderId=${folders.a}`)).data.length,
      0,
      "files inside a trashed folder are trashed too",
    );
    const trash = (await call("GET", "/api/trash")).data;
    assert(trash.folders.some((f) => f.id === folders.a));
    assert(
      !trash.folders.some((f) => f.id === folders.b),
      "children are hidden under their trashed parent",
    );
    assert.equal(
      (await call("POST", `/api/trash/${folders.a}/restore`)).status,
      200,
    );
    assert(
      (await call("GET", `/api/files?folderId=${folders.a}`)).data.length > 5,
    );
  });
  await test("storage stats use real numbers", async () => {
    const s = (await call("GET", "/api/storage")).data;
    assert(
      s.used >= 0 &&
        s.limit > 0 &&
        s.available === Math.max(0, s.limit - s.used),
    );
  });
  await test("clean up: delete test folder permanently", async () => {
    await call("DELETE", `/api/folders/${folders.a}`);
    assert.equal(
      (await call("DELETE", `/api/trash/${folders.a}/permanent`)).status,
      200,
    );
  });
  await test("logout invalidates the session", async () => {
    assert.equal((await call("POST", "/api/auth/logout")).status, 200);
    assert.equal((await call("GET", "/api/files")).status, 401);
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
