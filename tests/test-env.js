// Shows which settings are present (never prints secret values).
//   npm run test:env
require("dotenv").config();
const set = (k) => (process.env[k] ? "set" : "MISSING");
console.log("PORT:", process.env.PORT || "(default 3000)");
console.log(
  "VAULT_PASSWORD:",
  process.env.VAULT_PASSWORD
    ? process.env.VAULT_PASSWORD === "12345"
      ? "set (still the default 12345 - change it!)"
      : "set"
    : "MISSING (default 12345 will be used)",
);
for (const k of [
  "SESSION_SECRET",
  "MONGODB_URI",
  "IDRIVE_ENDPOINT",
  "IDRIVE_REGION",
  "IDRIVE_ACCESS_KEY_ID",
  "IDRIVE_SECRET_ACCESS_KEY",
  "IDRIVE_BUCKET_NAME",
])
  console.log(`${k}:`, set(k));
