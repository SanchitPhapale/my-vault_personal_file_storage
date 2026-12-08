// ============================================================
// migrate-metadata.js — one-time, SAFE import of the older MyVault metadata
// (metadata/meta.json + metadata/activity.json stored in IDrive) into MongoDB.
//
//   npm run migrate
//
// What it does:
//   1. Reads the old JSON from IDrive (read-only — never modified or deleted).
//   2. Saves a local backup copy: legacy-metadata-backup-<time>.json
//   3. Adds every file/folder/share/activity record to MongoDB, keeping the
//      same IDs and storage keys. Records already in MongoDB are never overwritten.
//   4. Verifies that every old file ID now exists in MongoDB.
//
// Note: the server also does this automatically on first start when the
// database is empty, so you normally do not need to run this by hand.
// ============================================================
require("dotenv").config();
const fs = require("fs");
const storage = require("./idrive");
const { connectDb, importLegacyMetadata } = require("./server");

(async () => {
  try {
    if (!storage.isConfigured())
      throw new Error(
        `IDrive is not configured (missing: ${storage.missingConfig().join(", ")})`,
      );
    if (!process.env.MONGODB_URI)
      throw new Error("MONGODB_URI is not set in .env");

    console.log("Reading old metadata from IDrive (read-only)...");
    const meta = await storage.getJSON("metadata/meta.json", null);
    const activity = await storage.getJSON("metadata/activity.json", []);
    if (!meta) {
      console.log(
        "No old metadata found in IDrive (metadata/meta.json). Nothing to migrate.",
      );
      process.exit(0);
    }
    const backup = `legacy-metadata-backup-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
    fs.writeFileSync(backup, JSON.stringify({ meta, activity }, null, 2));
    console.log(
      `Backup saved: ${backup} (keep it somewhere safe; it is git-ignored)`,
    );

    const db = await connectDb({ autoImport: false });
    if (!db)
      throw new Error(
        "Could not connect to MongoDB. Check MONGODB_URI and Atlas network access.",
      );

    const result = await importLegacyMetadata({ force: true });
    console.log("Result:", result);
    if (result.verifiedMissing) {
      console.error(
        "Some files could not be verified. Do not delete anything; check the log above.",
      );
      process.exit(2);
    }
    console.log(
      "Done. Your old IDrive metadata files were left untouched as an extra backup.",
    );
    process.exit(0);
  } catch (e) {
    console.error("Migration failed:", e.message);
    process.exit(1);
  }
})();
