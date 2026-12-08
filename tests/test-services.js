// Live check of the two cloud services using your real .env.
// It only creates and removes its own temporary test data.
//   npm run test:services
require("dotenv").config();
const crypto = require("crypto");
const assert = require("assert");
const storage = require("../idrive");
const { MongoClient } = require("mongodb");

let failed = 0;
const step = async (name, fn) => {
  try {
    await fn();
    console.log("  ✅", name);
  } catch (e) {
    failed++;
    console.log("  ❌", name, "-", e.message);
  }
};

(async () => {
  console.log("IDrive e2");
  if (!storage.isConfigured()) {
    failed++;
    console.log(
      "  ❌ not configured, missing:",
      storage.missingConfig().join(", "),
    );
  } else {
    const key = `tests/${crypto.randomBytes(6).toString("hex")}.bin`;
    const copyKey = key + ".copy";
    const data = crypto.randomBytes(256 * 1024); // arbitrary binary
    await step("bucket reachable", () => storage.checkConnection());
    await step("upload object", () =>
      storage.putBuffer(key, data, "application/octet-stream"),
    );
    await step("object exists + size matches", async () => {
      const h = await storage.headFile(key);
      assert(h && h.ContentLength === data.length);
    });
    await step("download is byte-identical", async () => {
      const r = await storage.getFile(key);
      const chunks = [];
      for await (const c of r.Body) chunks.push(c);
      assert(Buffer.concat(chunks).equals(data));
    });
    await step("range request works", async () => {
      const r = await storage.getFile(key, "bytes=10-19");
      const chunks = [];
      for await (const c of r.Body) chunks.push(c);
      assert(Buffer.concat(chunks).equals(data.subarray(10, 20)));
    });
    await step("server-side copy", async () => {
      await storage.copyFile(key, copyKey);
      assert(await storage.fileExists(copyKey));
    });
    await step("delete objects", async () => {
      await storage.deleteFile(key);
      await storage.deleteFile(copyKey);
      assert(!(await storage.fileExists(key)));
      assert(!(await storage.fileExists(copyKey)));
    });
    await step(
      "missing object is reported as missing (not an error)",
      async () => {
        assert.strictEqual(
          await storage.headFile("tests/does-not-exist"),
          null,
        );
      },
    );
  }

  console.log("MongoDB Atlas");
  if (!process.env.MONGODB_URI) {
    failed++;
    console.log("  ❌ MONGODB_URI is not set");
  } else {
    const client = new MongoClient(process.env.MONGODB_URI, {
      serverSelectionTimeoutMS: 8000,
    });
    try {
      await step("connect", () => client.connect());
      const dbName = process.env.MONGODB_DB_NAME;
      let db = client.db(dbName || undefined);
      if (!dbName && db.databaseName === "test") db = client.db("myvault");
      const c = db.collection("_selftest");
      const id = crypto.randomBytes(6).toString("hex");
      await step("create document", () => c.insertOne({ id, v: 1 }));
      await step("read document", async () =>
        assert((await c.findOne({ id })).v === 1),
      );
      await step("update document", async () => {
        await c.updateOne({ id }, { $set: { v: 2 } });
        assert((await c.findOne({ id })).v === 2);
      });
      await step("delete document", async () => {
        await c.deleteOne({ id });
        assert(!(await c.findOne({ id })));
      });
      await c.drop().catch(() => {});
    } finally {
      await client.close().catch(() => {});
    }
  }
  console.log(failed ? `\n${failed} check(s) failed` : "\nAll checks passed");
  process.exit(failed ? 1 : 0);
})();
