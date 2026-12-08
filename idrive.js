// ============================================================
// idrive.js — IDrive e2 (S3-compatible) object storage helper
//
// This is the ONLY file that talks to the object store. The rest of
// the app calls these functions and never needs to know how storage works.
// Nothing here runs at import time except creating a lazy client, so the
// server can still start when IDrive is not configured.
// ============================================================

const fs = require("fs");
const {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
  HeadBucketCommand,
  CopyObjectCommand,
} = require("@aws-sdk/client-s3");

const REQUIRED_ENV = [
  "IDRIVE_ENDPOINT",
  "IDRIVE_REGION",
  "IDRIVE_ACCESS_KEY_ID",
  "IDRIVE_SECRET_ACCESS_KEY",
  "IDRIVE_BUCKET_NAME",
];

const BUCKET = process.env.IDRIVE_BUCKET_NAME;

let client = null;

/** True when every IDrive environment variable has a value. */
function isConfigured() {
  return REQUIRED_ENV.every((k) => !!process.env[k]);
}

/** Names of missing variables (safe to show — never the values). */
function missingConfig() {
  return REQUIRED_ENV.filter((k) => !process.env[k]);
}

function getClient() {
  if (!isConfigured()) {
    const err = new Error("IDrive e2 is not configured");
    err.code = "STORAGE_NOT_CONFIGURED";
    throw err;
  }
  if (!client) {
    client = new S3Client({
      region: process.env.IDRIVE_REGION,
      endpoint: process.env.IDRIVE_ENDPOINT,
      forcePathStyle: true,
      // Newer SDK versions add default checksums that some S3-compatible
      // providers reject. Only use them when an operation requires them.
      requestChecksumCalculation: "WHEN_REQUIRED",
      responseChecksumValidation: "WHEN_REQUIRED",
      credentials: {
        accessKeyId: process.env.IDRIVE_ACCESS_KEY_ID,
        secretAccessKey: process.env.IDRIVE_SECRET_ACCESS_KEY,
      },
    });
  }
  return client;
}

function isNotFound(error) {
  return (
    error &&
    (error.name === "NotFound" ||
      error.name === "NoSuchKey" ||
      error.Code === "NoSuchKey" ||
      error.$metadata?.httpStatusCode === 404)
  );
}

/** Upload a local (temporary) file by streaming it. Returns the key. */
async function uploadFile(localPath, key, contentType, size) {
  const stream = fs.createReadStream(localPath);
  try {
    await getClient().send(
      new PutObjectCommand({
        Bucket: process.env.IDRIVE_BUCKET_NAME,
        Key: key,
        Body: stream,
        ContentLength: size,
        ContentType: contentType || "application/octet-stream",
      }),
    );
  } finally {
    stream.destroy();
  }
  return key;
}

/** Upload a small in-memory value (used by tests and JSON helpers). */
async function putBuffer(key, buffer, contentType) {
  await getClient().send(
    new PutObjectCommand({
      Bucket: process.env.IDRIVE_BUCKET_NAME,
      Key: key,
      Body: buffer,
      ContentLength: buffer.length,
      ContentType: contentType || "application/octet-stream",
    }),
  );
  return key;
}

/**
 * Get an object. `range` is an optional HTTP range string like "bytes=0-99".
 * The result has `.Body` (a readable stream), `.ContentLength`, `.ContentRange`.
 */
async function getFile(key, range) {
  return getClient().send(
    new GetObjectCommand({
      Bucket: process.env.IDRIVE_BUCKET_NAME,
      Key: key,
      ...(range ? { Range: range } : {}),
    }),
  );
}

/** Read the first `bytes` bytes of an object into a Buffer. */
async function readHead(key, bytes = 512) {
  const res = await getFile(key, `bytes=0-${bytes - 1}`);
  const chunks = [];
  for await (const chunk of res.Body) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/** Delete an object. S3 deletes are idempotent (missing key is not an error). */
async function deleteFile(key) {
  await getClient().send(
    new DeleteObjectCommand({
      Bucket: process.env.IDRIVE_BUCKET_NAME,
      Key: key,
    }),
  );
}

/** Object metadata (size, type, ETag) or null if it does not exist. */
async function headFile(key) {
  try {
    return await getClient().send(
      new HeadObjectCommand({
        Bucket: process.env.IDRIVE_BUCKET_NAME,
        Key: key,
      }),
    );
  } catch (error) {
    if (isNotFound(error)) return null;
    throw error;
  }
}

async function fileExists(key) {
  return (await headFile(key)) !== null;
}

/** Server-side copy inside the bucket (no download/upload needed). */
async function copyFile(sourceKey, destKey) {
  const bucket = process.env.IDRIVE_BUCKET_NAME;
  await getClient().send(
    new CopyObjectCommand({
      Bucket: bucket,
      Key: destKey,
      CopySource: encodeURIComponent(`${bucket}/${sourceKey}`).replace(
        /%2F/g,
        "/",
      ),
    }),
  );
  return destKey;
}

/** Non-destructive connectivity check used by /api/health. */
async function checkConnection() {
  await getClient().send(
    new HeadBucketCommand({ Bucket: process.env.IDRIVE_BUCKET_NAME }),
  );
  return true;
}

// ---- JSON helpers (used only to read data from the older JSON-based MyVault) ----

async function getJSON(key, defaultValue) {
  try {
    const result = await getFile(key);
    const text = await result.Body.transformToString();
    return JSON.parse(text);
  } catch (error) {
    if (isNotFound(error)) return defaultValue;
    throw error;
  }
}

module.exports = {
  BUCKET,
  isConfigured,
  missingConfig,
  isNotFound,
  uploadFile,
  putBuffer,
  getFile,
  readHead,
  deleteFile,
  headFile,
  fileExists,
  copyFile,
  checkConnection,
  getJSON,
};
