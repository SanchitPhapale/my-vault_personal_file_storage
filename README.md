# MyVault — Your Personal File Space

*Your files. Your space. Your control.*

MyVault is a private, password-protected cloud file manager that runs in any web browser. Open the site from any computer, log in, and you can search, download, upload and organise your files without plugging anything in.

Made with ❤️ by [SanchitBuilds.com](https://sanchitbuilds.vercel.app/)

---

## 1. What you get

- Password login with a **24-hour server-side session** and a live countdown.
- **Upload any file type**: no extension whitelist, unknown extensions and files with no extension are accepted.
- Nested folders, rename, move, **copy files**, favorites, recent files, Trash with restore, permanent delete and Empty Trash.
- Search across all folders, with filters (All, Docs, PDF, Images, Videos, Audio, Archives, Code, CAD, Other) and sorting.
- Duplicate-name handling: **Replace / Keep Both / Cancel**.
- Upload queue with progress, speed, time remaining, cancel and retry. Drag and drop anywhere.
- Safe preview for images, PDF, audio, video and text/code/CSV. Everything else says "Preview unavailable" and can still be downloaded.
- Streaming downloads, **folder download as ZIP**, and multi-select download as ZIP.
- Share links: expiry 1 h / 6 h / 24 h / 7 days, view / download / both, optional password and download limit, revoke any time.
- Storage page with real numbers, largest files, category breakdown and an integrity check.
- Activity history with an action/date filter, and a metadata export (JSON backup).
- Dark / Light / System theme, accent colours, compact view, mobile bottom navigation.
- Keyboard shortcuts: `Ctrl+K` search, `Ctrl+U` upload, `Ctrl+Shift+N` new folder, `Delete` move to Trash, `Esc` close.

## 2. Technology

| Part | Technology |
|---|---|
| Frontend | HTML5, CSS3, vanilla JavaScript (`index.html`, `style.css`, `script.js`) |
| Backend | Node.js + Express REST API (`server.js`) |
| Metadata database | MongoDB Atlas |
| File contents | IDrive e2 through the S3-compatible AWS SDK (`idrive.js`) |
| Config | `.env` through dotenv |
| Hosting | Render |

## 3. How it works (the simple version)

```
Browser  →  Express (checks your login)  →  IDrive e2   (the actual file bytes)
                                         →  MongoDB     (names, folders, favorites, shares, activity, sessions)
```

- **IDrive e2** holds only the file contents, under random names like `files/3fa9…`. Your real filename is never used as the storage name.
- **MongoDB Atlas** holds everything *about* the files. Nothing permanent is kept on Render's disk. Uploads pass through a temporary folder and are deleted right after.
- The browser never sees your IDrive keys, your database address or your password.

## 4. Before you start — accounts you need

1. **MongoDB Atlas** (free tier is enough)
   1. Create an account at mongodb.com/atlas and create a free cluster.
   2. *Database Access* → add a database user (username + password).
   3. *Network Access* → add an IP address. For Render use `0.0.0.0/0` (allow from anywhere); the database password is what protects it, so make that password strong.
   4. *Connect* → *Drivers* → copy the connection string. Replace `<password>` with your database user's password. This is your `MONGODB_URI`.
2. **IDrive e2**
   1. Create a **bucket** (keep it private).
   2. Create an **access key** and copy the Access Key ID and Secret Access Key (the secret is shown only once).
   3. Note the bucket's **endpoint** (looks like `https://xxxx.region.idrivee2-xx.com`) and its **region**.

## 5. Run it on Windows

1. Install **Node.js LTS** from nodejs.org (accept the defaults). Optionally install **Git** from git-scm.com.
2. Extract the ZIP and open the `MyVault` folder in **VS Code** (File → Open Folder).
3. Open a terminal in VS Code (Terminal → New Terminal) or open Command Prompt in the folder.
4. Install the dependencies:
   ```cmd
   npm install
   ```
5. Create your settings file:
   ```cmd
   copy .env.example .env
   ```
   Open `.env` and fill in `MONGODB_URI` and the five `IDRIVE_…` values. Generate a session secret with:
   ```cmd
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
   and paste the result as `SESSION_SECRET`.
6. Start it:
   ```cmd
   npm start
   ```
7. Open **http://localhost:3000**, log in with the password from `VAULT_PASSWORD`, and test: upload a file, download it, create a folder, search.

> ⚠️ **The default password is `12345`. It is only for first local testing.** Change `VAULT_PASSWORD` to a long private password before the site is reachable from the internet. The password lives only in `.env` / Render settings, never in the website code.

If MongoDB or IDrive is not configured, the server still starts and the login page loads. File actions then show a clear "not configured" message instead of pretending to work. The terminal prints what is missing.

### Settings reference (`.env`)

| Variable | Meaning |
|---|---|
| `PORT` | Local port (Render sets its own) |
| `VAULT_PASSWORD` | Your login password |
| `SESSION_SECRET` | Long random string used to sign the session cookie |
| `SESSION_DURATION_HOURS` | Login length, default 24 |
| `MONGODB_URI`, `MONGODB_DB_NAME` | Atlas connection string; optional database name (default `myvault`) |
| `IDRIVE_ENDPOINT`, `IDRIVE_REGION`, `IDRIVE_ACCESS_KEY_ID`, `IDRIVE_SECRET_ACCESS_KEY`, `IDRIVE_BUCKET_NAME` | Your IDrive e2 details |
| `MAX_FILE_SIZE` | Largest single upload in bytes (default 500 MB) |
| `STORAGE_LIMIT` | Your storage quota in bytes (default 10 GB). Set it to your real IDrive plan size. |
| `MAX_CONCURRENT_UPLOADS` | Default simultaneous uploads (1–6) |

## 6. Use it from your phone or another PC on the same Wi-Fi

1. Run `npm start`. The terminal prints a line like `On your Wi-Fi network: http://192.168.1.25:3000`. (You can also find your IPv4 address with `ipconfig`.)
2. On the other device, open that address in the browser.
3. If it does not load, Windows Firewall may be blocking Node. Allow **Node.js** on **Private networks** when Windows asks, or add an inbound rule for TCP port 3000 on the Private profile.
4. Only do this on a network you trust, and only with a strong password. Do not forward the port on your router.

## 7. Put it on GitHub (private)

1. Create a **private** repository on github.com (do not tick "add README").
2. In the MyVault folder:
   ```cmd
   git init
   git add .
   git commit -m "MyVault"
   git branch -M main
   git remote add origin https://github.com/YOUR-NAME/MyVault.git
   git push -u origin main
   ```
3. Check that `.env` is **not** in the list on GitHub. `.gitignore` already excludes it, plus backups and `node_modules`.
4. Later updates: `git add .` → `git commit -m "what changed"` → `git push`.

Never commit `.env`, keys, passwords, the session secret or backup files.

## 8. Deploy on Render

1. Create an account at render.com and connect your GitHub.
2. **New → Web Service** → pick your MyVault repository.
3. Settings:
   - Runtime: **Node**
   - Build command: `npm install`
   - Start command: `npm start`
   - Health check path: `/api/health`
4. Under **Environment**, add the variables: `NODE_ENV=production`, `VAULT_PASSWORD`, `SESSION_SECRET`, `MONGODB_URI`, the five `IDRIVE_…` values, `STORAGE_LIMIT`, `MAX_FILE_SIZE`. Do **not** set `PORT`; Render provides it.
5. Click **Deploy** and watch the logs. When you see `MyVault running`, open the `.onrender.com` address.
6. Test: log in, upload, download, then restart the service from the Render dashboard and confirm your files and folders are still there (they live in MongoDB and IDrive, not on Render).

Notes: Render's free plan puts the service to sleep when idle, so the first request after a break can take about a minute. Login sessions survive restarts because they are stored in MongoDB.

## 9. Upgrading from the earlier MyVault (JSON metadata in IDrive)

The older version kept its file list as a JSON file inside IDrive. This version keeps it in MongoDB.

- On first start, if the database is empty and the old `metadata/meta.json` exists in your bucket, MyVault **copies** it into MongoDB automatically. File IDs, folder IDs, storage keys and favorites are kept, and your existing IDrive files are used exactly where they are.
- The old JSON in IDrive is **never modified or deleted**.
- To run it yourself with a backup and verification: `npm run migrate`. It saves a local `legacy-metadata-backup-<time>.json` first (keep it private; it is git-ignored) and checks the file IDs afterwards.
- The import only adds missing records and never overwrites existing ones.

## 10. Upload behaviour and file support

- Any file is accepted: `.step`, `.sldprt`, `.dwg`, `.xyz123`, files with no extension, binary files. There is no extension list that blocks uploads.
- The file type is decided from the extension **and** the file's first bytes. The browser's claimed type is never trusted by itself. Unknown files are stored as generic data with a generic icon.
- Each file gets a random storage key and a SHA-256 checksum, shown in File Details.
- Files are streamed to IDrive from a temporary file, not held in memory. Maximum size per file is `MAX_FILE_SIZE` (default 500 MB). Uploads are **a single streamed request, not resumable**: if the connection drops, use Retry to start that file again.
- Uploading the same name into a folder asks Replace / Keep Both / Cancel. Nothing is overwritten without your choice.
- If a file with identical content already exists elsewhere, you are told, and the upload still completes.

### Preview limits

Preview is separate from storage. Previewed: images, PDF, audio, video, text/code/CSV (first 2 MB). Not previewed: Office files, CAD, archives, and anything unknown. For those use Download. HTML and SVG are never rendered inside MyVault; they are shown as plain text or download-only, so an uploaded page can never run script in your vault.

## 11. Security summary

- Password checked on the server only. Session = random token in an **HTTP-only, SameSite** cookie (**Secure** in production). Only a hash of the token is stored in MongoDB, with a 24-hour expiry enforced by the server.
- CSRF token required on every change, plus an Origin check.
- Login is rate-limited (8 wrong attempts per 15 minutes per IP). Share-link passwords are rate-limited too.
- Strict security headers and a Content-Security-Policy; no inline scripts.
- Downloads are forced as attachments, uploaded content is never executed, filenames are sanitised in headers.
- Share links use long random tokens, expire on schedule, can be revoked, and never reveal storage paths.
- Secrets exist only in `.env` / Render environment variables.

## 12. Backup and recovery

- **Metadata export:** Settings → Backup → *Download* saves a JSON copy of your file/folder records and activity (not the file contents).
- **MongoDB Atlas:** the free tier has no automatic backups. Use a paid tier's backups or `mongodump` regularly. A metadata export is a convenient extra.
- **IDrive e2:** the files themselves live here. Consider enabling bucket versioning/object lock in IDrive for protection against accidental deletes, and check your plan's retention rules.
- **Integrity check:** Storage → *Run integrity check* compares every database record with its IDrive object (exists, correct size) without changing anything.
- Items in Trash are kept until you delete them permanently. Nothing is deleted automatically. Permanent delete removes the IDrive object first and only then the record; if IDrive fails, the record is kept so nothing is orphaned.

## 13. Tests

```cmd
npm test                 (unit tests for the helper functions; no accounts needed)
npm run test:env         (checks your .env values are present)
npm run test:services    (real round trip against your MongoDB + IDrive; creates and deletes its own test data)
npm run test:e2e         (full API test against a running server: start `npm start` first)
```

`test:services` and `test:e2e` need your real credentials, so run them on your own computer after filling in `.env`.

## 14. Troubleshooting

| Problem | Fix |
|---|---|
| `'node' is not recognized` | Install Node.js, then close and reopen the terminal. |
| `npm install` fails | Check your internet; try again. Delete `node_modules` and retry. |
| Login page works but files say "database not configured" | `MONGODB_URI` is empty/wrong, or Atlas *Network Access* does not allow your IP. |
| "Storage is not configured" | Fill all five `IDRIVE_…` values; no spaces or quotes. Visit `/api/health/storage`. |
| Upload fails with a signature/403 error | Wrong key/secret, or the key has no access to that bucket. Check endpoint and region. |
| Port already in use | Change `PORT` in `.env`, or close the other program. |
| Logged out right away on Render | Set `NODE_ENV=production` and a fixed `SESSION_SECRET`; check MongoDB is connected. |
| "Too many attempts" at login | Wait 15 minutes. |
| Phone cannot open the LAN address | Same Wi-Fi? Firewall rule for Private networks? Use the IPv4 address, not `localhost`. |

Health pages: `/api/health` (overall), `/api/health/database`, `/api/health/storage`. They perform real checks and never show secrets.

## 15. What is NOT included (honest list)

These were in the wish-list but are **not implemented**, so there is no button for them:

- File version history (Replace overwrites the file; the old object is deleted after the new one is saved).
- Tags and pinned quick-access folders.
- Resumable / multipart uploads.
- Automatic Trash retention (auto-empty after N days).
- Copying whole folders (files can be copied; folders can be moved).
- `SHARE_BASE_URL` (share links always use the address you opened the site from).
- Duplicate-file cleanup tool.

Also note: the capacity shown on the Storage page is your configured `STORAGE_LIMIT`, not something read from IDrive.

## 16. Files in this project

```
index.html   page structure          style.css   all styling
script.js    all browser code        server.js   Express API
idrive.js    IDrive e2 storage helper
migrate-metadata.js   one-time import from the older JSON version
tests/       automated tests         .env.example  settings template
```

© 2026 MyVault. All rights reserved.
