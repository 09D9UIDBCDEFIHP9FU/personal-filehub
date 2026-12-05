
require("dotenv").config();

const express = require("express");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { google } = require("googleapis");
const { createClient } = require("@supabase/supabase-js");

const app = express();
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);

const SESSION_SECRET = process.env.SESSION_SECRET || "";
const COOKIE_NAME = "filehub_auth";
const SESSION_TTL_SECONDS = 8 * 60 * 60;

// Persistent OAuth-token storage. Render Free has an ephemeral filesystem,
// so Supabase is the durable store; local JSON remains a development fallback.
const SUPABASE_URL = String(process.env.SUPABASE_URL || "").trim();
const SUPABASE_SERVICE_ROLE_KEY = String(process.env.SUPABASE_SERVICE_ROLE_KEY || "").trim();
const supabase = SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    })
  : null;
if ((SUPABASE_URL && !SUPABASE_SERVICE_ROLE_KEY) || (!SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY)) {
  throw new Error("Set both SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY, or leave both unset for local development.");
}
const persistentConnections = new Map();

if (SESSION_SECRET.length < 32) {
  throw new Error(
    "Set SESSION_SECRET to a random secret of at least 32 characters in Render and local .env."
  );
}

// =====================================
// EXPRESS CONFIGURATION
// =====================================

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

// Give every request a trace ID for correlating server and client errors.
app.use((req, res, next) => {
  req.id = crypto.randomUUID();
  res.setHeader("X-Request-ID", req.id);
  next();
});

// Capture API failures in the private SystemLogs sheet queue.
app.use((req, res, next) => {
  res.on("finish", () => {
    if (!req.path.startsWith("/api/") || req.path === "/api/system/client-log") return;
    if (res.statusCode >= 400) {
      logSystemEvent(req, "API_REQUEST_FAILED", {
        level: res.statusCode >= 500 ? "ERROR" : "WARN",
        statusCode: res.statusCode, service: "api",
        message: `${req.method} ${req.path} returned HTTP ${res.statusCode}`
      });
    }
  });
  next();
});

// Capture server-side API failures for the admin audit trail. Request bodies,
// passwords, cookies, and query strings are deliberately never recorded.
app.use((req, res, next) => {
  res.on("finish", () => {
    const isApiRequest = req.path.startsWith("/api/");
    const isAuditEndpoint = req.path === "/api/activity/page" || req.path === "/api/admin/activity-logs";
    const isLoginAttempt = req.path === "/api/auth/login";
    if (isApiRequest && res.statusCode >= 400 && !isAuditEndpoint && !isLoginAttempt) {
      void logActivity(req, res.statusCode >= 500 ? "SERVER_ERROR" : "API_ERROR", {
        status: String(res.statusCode),
        details: `${req.method} ${req.path} returned HTTP ${res.statusCode}`
      });
    }
  });
  next();
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

// =====================================
// DIRECT GOOGLE DRIVE RESUMABLE UPLOAD CONFIGURATION
// =====================================

// Google Drive supports individual files up to 5 TB. Keep an optional
// application-level cap so the owner can lower it without changing code.
const DRIVE_MAX_FILE_SIZE_BYTES = 5 * 1000 * 1000 * 1000 * 1000;
const DEFAULT_MAX_FILE_SIZE_MB = DRIVE_MAX_FILE_SIZE_BYTES / (1024 * 1024);
const configuredMaxFileSizeMb = Number(process.env.MAX_FILE_SIZE_MB || DEFAULT_MAX_FILE_SIZE_MB);
const MAX_DRIVE_FILE_SIZE = Math.min(
  DRIVE_MAX_FILE_SIZE_BYTES,
  (Number.isFinite(configuredMaxFileSizeMb) ? Math.max(1, configuredMaxFileSizeMb) : DEFAULT_MAX_FILE_SIZE_MB) * 1024 * 1024
);

const ALLOWED_UPLOAD_MIME = /^(video\/|image\/|application\/pdf|application\/msword|application\/octet-stream|application\/vnd\.openxmlformats-officedocument\.|text\/plain)/i;

// =====================================
// LOCAL JSON DATABASE (temporary local development storage)
// =====================================

const LOCAL_DATA_DIR = path.join(__dirname, "data");
const LOCAL_DB_FILE = path.join(LOCAL_DATA_DIR, "filehub-db.json");

function ensureLocalDatabase() {
  fs.mkdirSync(LOCAL_DATA_DIR, { recursive: true });
  if (!fs.existsSync(LOCAL_DB_FILE)) {
    fs.writeFileSync(
      LOCAL_DB_FILE,
      JSON.stringify({ users: [], files: [] }, null, 2),
      { encoding: "utf8", mode: 0o600 }
    );
  }
}

function readLocalDatabase() {
  ensureLocalDatabase();
  try {
    const data = JSON.parse(fs.readFileSync(LOCAL_DB_FILE, "utf8"));
    return {
      users: Array.isArray(data.users) ? data.users : [],
      files: Array.isArray(data.files) ? data.files : [],
      logs: Array.isArray(data.logs) ? data.logs : []
    };
  } catch (error) {
    throw new Error(`Local database file is invalid: ${error.message}`);
  }
}

function writeLocalDatabase(data) {
  ensureLocalDatabase();
  const tempFile = `${LOCAL_DB_FILE}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(data, null, 2), {
    encoding: "utf8",
    mode: 0o600
  });
  fs.renameSync(tempFile, LOCAL_DB_FILE);
}

function parseBoolean(value) {
  return value === true || value === 1 || String(value).toLowerCase() === "true" || String(value) === "1";
}

// Accept Gmail, company emails, and valid custom-domain email addresses.
// There is intentionally no gmail.com-only restriction.
function isValidEmail(value) {
  const email = String(value || "").trim().toLowerCase();

  if (!email || email.length > 254 || /\\s/.test(email)) return false;

  const parts = email.split("@");
  if (parts.length !== 2) return false;

  const [localPart, domain] = parts;

  if (
    !localPart ||
    localPart.length > 64 ||
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..")
  ) return false;

  if (!domain || domain.length > 253 || !domain.includes(".")) return false;

  const labels = domain.split(".");
  if (labels.some(label =>
    !label ||
    label.length > 63 ||
    label.startsWith("-") ||
    label.endsWith("-") ||
    !/^[a-z0-9-]+$/i.test(label)
  )) return false;

  return /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i.test(localPart);
}

function safeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    active: !!user.active,
    createdAt: user.created_at
  };
}

async function getUsers() {
  if (isSheetsConnected()) {
    const rows = await readSheetRows("Users", "A2:I");
    return rows.map(row => ({
      id: String(row[0] || ""),
      name: String(row[1] || ""),
      email: String(row[2] || "").trim().toLowerCase(),
      password_hash: String(row[3] || ""),
      role: String(row[4] || "user"),
      active: parseBoolean(row[5]),
      drive_folder_id: String(row[6] || ""),
      created_at: String(row[7] || ""),
      password_change_pending: parseBoolean(row[8])
    }));
  }
  // Local JSON is used only for the initial admin bootstrap, until Sheets is connected.
  return readLocalDatabase().users;
}

async function getFiles() {
  if (isSheetsConnected()) {
    const rows = await readSheetRows("Files", "A2:G");
    return rows.map(row => ({
      id: String(row[0] || ""),
      user_id: String(row[1] || ""),
      name: String(row[2] || ""),
      mime_type: String(row[3] || "application/octet-stream"),
      size: Number(row[4] || 0),
      drive_file_id: String(row[5] || ""),
      created_at: String(row[6] || "")
    }));
  }
  return readLocalDatabase().files;
}

// =====================================
// DEVELOPER SYSTEM LOGGING (separate from ActivityLogs)
// =====================================
const SYSTEM_LOG_HEADERS = [
  "timestamp", "level", "event", "email", "role", "request_id",
  "method", "endpoint", "status_code", "service", "error_code",
  "message", "details", "environment", "ip", "user_agent"
];
const systemLogQueue = [];
let systemLogSheetReady = false;
let systemLogSheetSetupPromise = null;
let systemLogFlushPromise = null;
let systemLogRetryAfter = 0;
let systemLogFailureCount = 0;
const SYSTEM_LOG_BATCH_SIZE = 25;
const SYSTEM_LOG_QUEUE_LIMIT = 2000;

function safeLogText(value, max = 500) {
  return String(value == null ? "" : value)
    .replace(/(authorization|cookie|password|token|secret|api[_-]?key)\s*[:=]\s*[^,;\s]+/ig, "$1=[REDACTED]")
    .replace(/[\r\n\t]+/g, " ")
    .slice(0, max);
}

function logSystemEvent(req, event, options = {}) {
  const user = options.user || req?.currentUser || null;
  const row = [
    new Date().toISOString(),
    safeLogText(options.level || "ERROR", 20),
    safeLogText(event || "SYSTEM_EVENT", 80),
    safeLogText(user?.email || options.email || "", 254).toLowerCase(),
    safeLogText(user?.role || options.role || "anonymous", 20),
    safeLogText(req?.id || options.requestId || "", 80),
    safeLogText(req?.method || options.method || "", 12),
    safeLogText(req?.path || options.endpoint || "", 180),
    safeLogText(options.statusCode ?? "", 12),
    safeLogText(options.service || "backend", 40),
    safeLogText(options.errorCode || "", 100),
    safeLogText(options.message || "", 500),
    safeLogText(options.details || "", 1000),
    safeLogText(process.env.NODE_ENV || "development", 30),
    safeLogText(req?.ip || "", 80),
    safeLogText(req?.get?.("user-agent") || "", 300)
  ];
  if (systemLogQueue.length >= SYSTEM_LOG_QUEUE_LIMIT) systemLogQueue.shift();
  systemLogQueue.push(row);
  void flushSystemLogs();
}

async function ensureSystemLogsSheet() {
  if (systemLogSheetReady) return;
  if (systemLogSheetSetupPromise) return systemLogSheetSetupPromise;
  systemLogSheetSetupPromise = (async () => {
    const sheets = await getSheetsApi();
    const spreadsheetId = getSpreadsheetId();
    const metadata = await sheets.spreadsheets.get({
      spreadsheetId,
      fields: "sheets.properties(sheetId,title)"
    });
    const exists = (metadata.data.sheets || []).some(item => item.properties?.title === "SystemLogs");
    if (!exists) {
      try {
        await sheets.spreadsheets.batchUpdate({
          spreadsheetId,
          requestBody: { requests: [{ addSheet: { properties: { title: "SystemLogs" } } }] }
        });
      } catch (error) {
        // A concurrent instance may have created the tab. Do not issue another read here.
        if (!/already exists|duplicate/i.test(String(error.message || ""))) throw error;
      }
    }
    // Write the header without reading the sheet; this avoids extra Sheets read quota.
    await sheets.spreadsheets.values.update({
      spreadsheetId,
      range: "'SystemLogs'!A1:P1",
      valueInputOption: "RAW",
      requestBody: { values: [SYSTEM_LOG_HEADERS] }
    });
    systemLogSheetReady = true;
  })().catch(error => {
    systemLogSheetSetupPromise = null;
    throw error;
  });
  return systemLogSheetSetupPromise;
}

async function flushSystemLogs() {
  if (systemLogFlushPromise || !systemLogQueue.length || !isSheetsConnected() || Date.now() < systemLogRetryAfter) return systemLogFlushPromise;
  systemLogFlushPromise = (async () => {
    await ensureSystemLogsSheet();
    while (systemLogQueue.length) {
      const batch = systemLogQueue.splice(0, SYSTEM_LOG_BATCH_SIZE);
      try {
        const sheets = await getSheetsApi();
        await sheets.spreadsheets.values.append({
          spreadsheetId: getSpreadsheetId(),
          range: "'SystemLogs'!A:P",
          valueInputOption: "RAW",
          insertDataOption: "INSERT_ROWS",
          requestBody: { values: batch }
        });
        systemLogFailureCount = 0;
        systemLogRetryAfter = 0;
      } catch (error) {
        // Put the batch back at the front; a later interval/request retries it.
        systemLogQueue.unshift(...batch);
        if (systemLogQueue.length > SYSTEM_LOG_QUEUE_LIMIT) systemLogQueue.length = SYSTEM_LOG_QUEUE_LIMIT;
        systemLogFailureCount = Math.min(systemLogFailureCount + 1, 8);
        systemLogRetryAfter = Date.now() + Math.min(300000, 5000 * (2 ** systemLogFailureCount));
        console.error("System log flush failed:", error.message);
        break;
      }
    }
  })().catch(error => {
    systemLogSheetReady = false;
    systemLogSheetSetupPromise = null;
    systemLogFailureCount = Math.min(systemLogFailureCount + 1, 8);
    systemLogRetryAfter = Date.now() + Math.min(300000, 5000 * (2 ** systemLogFailureCount));
    console.error("System log setup failed:", error.message);
  }).finally(() => { systemLogFlushPromise = null; });
  return systemLogFlushPromise;
}
setInterval(() => { void flushSystemLogs(); }, 5000).unref();

const ACTIVITY_LOG_HEADERS = [
  "timestamp", "event", "actor_id", "name", "email", "role",
  "page", "status", "details", "ip", "user_agent"
];

async function ensureActivityLogsSheet() {
  if (!isSheetsConnected()) return;
  const sheets = await getSheetsApi();
  const spreadsheetId = getSpreadsheetId();
  const metadata = await sheets.spreadsheets.get({
    spreadsheetId,
    fields: "sheets.properties(sheetId,title)"
  });
  const tabs = metadata.data.sheets || [];
  let activityTab = tabs.find(item => item.properties.title === "ActivityLogs");
  if (!activityTab) {
    try {
      await sheets.spreadsheets.batchUpdate({
        spreadsheetId,
        requestBody: { requests: [{ addSheet: { properties: { title: "ActivityLogs" } } }] }
      });
    } catch (error) {
      // Another concurrent request may have created the tab first.
      const refreshed = await sheets.spreadsheets.get({
        spreadsheetId,
        fields: "sheets.properties(title)"
      });
      if (!(refreshed.data.sheets || []).some(item => item.properties.title === "ActivityLogs")) {
        throw error;
      }
    }
  }
  const header = await sheets.spreadsheets.values.get({
    spreadsheetId,
    range: "'ActivityLogs'!A1:K1"
  });
  const current = (header.data.values || [[]])[0] || [];
  if (ACTIVITY_LOG_HEADERS.some((value, index) => String(current[index] || "") !== value)) {
    await sheets.spreadsheets.values.update({
      spreadsheetId,
      range: "'ActivityLogs'!A1:K1",
      valueInputOption: "RAW",
      requestBody: { values: [ACTIVITY_LOG_HEADERS] }
    });
  }
}

async function logActivity(req, event, options = {}) {
  try {
    const user = options.user || req?.currentUser || null;
    const values = [
      new Date().toISOString(),
      String(event || "EVENT").slice(0, 60),
      String(user?.id || options.actorId || ""),
      String(user?.name || options.name || "").slice(0, 120),
      String(user?.email || options.email || "").slice(0, 254).toLowerCase(),
      String(user?.role || options.role || "anonymous").slice(0, 20),
      String(options.page || req?.path || "").slice(0, 180),
      String(options.status || "OK").slice(0, 30),
      String(options.details || "").slice(0, 500),
      String(req?.ip || "").slice(0, 80),
      String(req?.get?.("user-agent") || "").slice(0, 300)
    ];

    if (isSheetsConnected()) {
      await ensureActivityLogsSheet();
      const sheets = await getSheetsApi();
      await sheets.spreadsheets.values.append({
        spreadsheetId: getSpreadsheetId(),
        range: "'ActivityLogs'!A:K",
        valueInputOption: "RAW",
        insertDataOption: "INSERT_ROWS",
        requestBody: { values: [values] }
      });
    } else {
      const db = readLocalDatabase();
      db.logs.push(Object.fromEntries(ACTIVITY_LOG_HEADERS.map((key, index) => [key, values[index]])));
      if (db.logs.length > 10000) db.logs = db.logs.slice(-10000);
      writeLocalDatabase(db);
    }
  } catch (error) {
    console.error("Activity log write failed:", error.message);
    logSystemEvent(req, "GOOGLE_SHEETS_ACTIVITY_LOG_WRITE_FAILED", { level: "ERROR", service: "google-sheets", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message });
  }
}

async function getActivityLogs(limit = 300) {
  const max = Math.min(1000, Math.max(1, Number(limit) || 300));
  let rows;
  if (isSheetsConnected()) {
    await ensureActivityLogsSheet();
    rows = await readSheetRows("ActivityLogs", "A2:K");
  } else {
    rows = readLocalDatabase().logs.map(log => ACTIVITY_LOG_HEADERS.map(key => log[key] || ""));
  }
  return rows.slice(-max).reverse().map(row => ({
    timestamp: String(row[0] || ""), event: String(row[1] || ""),
    actorId: String(row[2] || ""), name: String(row[3] || ""),
    email: String(row[4] || ""), role: String(row[5] || ""),
    page: String(row[6] || ""), status: String(row[7] || ""),
    details: String(row[8] || ""), ip: String(row[9] || ""),
    userAgent: String(row[10] || "")
  }));
}

async function findUserByEmail(email) {
  const normalized = String(email || "").trim().toLowerCase();
  return (await getUsers()).find(user => user.email === normalized) || null;
}

async function findUserById(id) {
  return (await getUsers()).find(user => user.id === String(id)) || null;
}

async function appendRow(tab, values) {
  const allowedRanges = { Users: "A:I", Files: "A:G" };
  if (!allowedRanges[tab]) throw new Error(`Unknown database tab: ${tab}`);

  if (isSheetsConnected()) {
    const sheets = await getSheetsApi();
    const spreadsheetId = getSpreadsheetId();
    try {
      await sheets.spreadsheets.values.append({
        spreadsheetId,
        range: `'${tab}'!${allowedRanges[tab]}`,
        valueInputOption: "RAW",
        insertDataOption: "INSERT_ROWS",
        requestBody: { values: [values.map(value => value == null ? "" : value)] }
      });
    } catch (error) {
      logSystemEvent(null, "GOOGLE_SHEETS_WRITE_FAILED", { level: "ERROR", service: "google-sheets", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message, details: `tab=${tab}; operation=append` });
      throw error;
    }
    return;
  }

  const db = readLocalDatabase();
  if (tab === "Users") {
    db.users.push({
      id: String(values[0] || ""), name: String(values[1] || ""),
      email: String(values[2] || "").toLowerCase(), password_hash: String(values[3] || ""),
      role: String(values[4] || "user"), active: parseBoolean(values[5]),
      drive_folder_id: String(values[6] || ""), created_at: String(values[7] || ""),
      password_change_pending: parseBoolean(values[8])
    });
  } else {
    db.files.push({
      id: String(values[0] || ""), user_id: String(values[1] || ""),
      name: String(values[2] || ""), mime_type: String(values[3] || "application/octet-stream"),
      size: Number(values[4] || 0), drive_file_id: String(values[5] || ""),
      created_at: String(values[6] || "")
    });
  }
  writeLocalDatabase(db);
}

async function updateUser(id, updates) {
  if (isSheetsConnected()) {
    const sheets = await getSheetsApi();
    const rows = await readSheetRows("Users", "A2:I");
    const index = rows.findIndex(row => String(row[0] || "") === String(id));
    if (index < 0) throw new Error("User not found in Google Sheets.");

    const row = rows[index].slice(0, 9);
    while (row.length < 9) row.push("");
    const columns = {
      id: 0, name: 1, email: 2, password_hash: 3, role: 4,
      active: 5, drive_folder_id: 6, created_at: 7, password_change_pending: 8
    };
    for (const [key, value] of Object.entries(updates || {})) {
      if (Object.prototype.hasOwnProperty.call(columns, key)) {
        row[columns[key]] = (key === "active" || key === "password_change_pending")
          ? (parseBoolean(value) ? "1" : "0")
          : (value == null ? "" : value);
      }
    }
    await sheets.spreadsheets.values.update({
      spreadsheetId: getSpreadsheetId(),
      range: `'Users'!A${index + 2}:I${index + 2}`,
      valueInputOption: "RAW",
      requestBody: { values: [row] }
    });
    return {
      id: String(row[0]), name: String(row[1]), email: String(row[2]).toLowerCase(),
      password_hash: String(row[3]), role: String(row[4]), active: parseBoolean(row[5]),
      drive_folder_id: String(row[6]), created_at: String(row[7]),
      password_change_pending: parseBoolean(row[8])
    };
  }

  const db = readLocalDatabase();
  const user = db.users.find(item => item.id === String(id));
  if (!user) throw new Error("User not found in local database.");
  Object.assign(user, updates);
  writeLocalDatabase(db);
  return user;
}

async function deleteUserAndFiles(id) {
  if (isSheetsConnected()) {
    const sheets = await getSheetsApi();
    const [userRows, fileRows, metadata] = await Promise.all([
      readSheetRows("Users", "A2:I"),
      readSheetRows("Files", "A2:G"),
      sheets.spreadsheets.get({
        spreadsheetId: getSpreadsheetId(),
        fields: "sheets.properties(sheetId,title)"
      })
    ]);
    const sheetIds = Object.fromEntries(
      (metadata.data.sheets || []).map(item => [item.properties.title, item.properties.sheetId])
    );
    const userIndexes = [];
    const fileIndexes = [];
    userRows.forEach((row, index) => {
      if (String(row[0] || "") === String(id)) userIndexes.push(index + 1);
    });
    fileRows.forEach((row, index) => {
      if (String(row[1] || "") === String(id)) fileIndexes.push(index + 1);
    });
    const requests = [];
    for (const [tab, indexes] of [["Users", userIndexes], ["Files", fileIndexes]]) {
      if (sheetIds[tab] == null) throw new Error(`Google Sheet tab '${tab}' was not found.`);
      indexes.sort((a, b) => b - a).forEach(zeroBasedStart => {
        requests.push({ deleteDimension: {
          range: { sheetId: sheetIds[tab], dimension: "ROWS", startIndex: zeroBasedStart, endIndex: zeroBasedStart + 1 }
        }});
      });
    }
    if (requests.length) {
      await sheets.spreadsheets.batchUpdate({
        spreadsheetId: getSpreadsheetId(), requestBody: { requests }
      });
    }
    return;
  }

  const db = readLocalDatabase();
  db.users = db.users.filter(user => user.id !== String(id));
  db.files = db.files.filter(file => file.user_id !== String(id));
  writeLocalDatabase(db);
}

// =====================================
// SIGNED COOKIE SESSION
// =====================================

function signSession(payload) {
  const body = Buffer
    .from(JSON.stringify(payload))
    .toString("base64url");

  const signature = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(body)
    .digest("base64url");

  return `${body}.${signature}`;
}

function verifySession(token) {
  if (!token || typeof token !== "string") {
    return null;
  }

  const parts = token.split(".");

  if (parts.length !== 2) {
    return null;
  }

  const [body, suppliedSignature] = parts;

  const expectedSignature = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(body)
    .digest();

  let actualSignature;

  try {
    actualSignature = Buffer.from(
      suppliedSignature,
      "base64url"
    );
  } catch {
    return null;
  }

  if (
    actualSignature.length !== expectedSignature.length ||
    !crypto.timingSafeEqual(
      actualSignature,
      expectedSignature
    )
  ) {
    return null;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(body, "base64url").toString("utf8")
    );

    if (
      !payload.uid ||
      !payload.exp ||
      payload.exp < Math.floor(Date.now() / 1000)
    ) {
      return null;
    }

    return payload;

  } catch {
    return null;
  }
}

function readCookie(req, name) {
  const header = req.headers.cookie || "";

  for (const part of header.split(";")) {
    const index = part.indexOf("=");

    if (index < 0) continue;

    if (part.slice(0, index).trim() === name) {
      return decodeURIComponent(
        part.slice(index + 1).trim()
      );
    }
  }

  return "";
}

function setAuthCookie(res, user) {
  const token = signSession({
    uid: user.id,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS
  });

  const secure =
    process.env.NODE_ENV === "production"
      ? "; Secure"
      : "";

  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SECONDS}${secure}`
  );
}

function clearAuthCookie(res) {
  const secure =
    process.env.NODE_ENV === "production"
      ? "; Secure"
      : "";

  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`
  );
}

// =====================================
// AUTHENTICATION MIDDLEWARE
// =====================================

async function requireAuth(req, res, next) {
  try {
    const payload = verifySession(
      readCookie(req, COOKIE_NAME)
    );

    if (!payload) {
      return res.status(401).json({
        error: "Please log in."
      });
    }

    const user = await findUserById(payload.uid);

    if (!user || !user.active) {
      clearAuthCookie(res);

      return res.status(401).json({
        error: "Your account is unavailable. Please contact admin."
      });
    }

    req.currentUser = user;

    return next();

  } catch (error) {
    console.error(
      "Authentication lookup failed:",
      error
    );

    return res.status(503).json({
      error: "Authentication service temporarily unavailable."
    });
  }
}

async function requireAdmin(req, res, next) {
  await requireAuth(req, res, () => {
    if (req.currentUser.role !== "admin") {
      return res.status(403).json({
        error: "Admin access required."
      });
    }

    return next();
  });
}


// =====================================
// CLIENT GOOGLE DRIVE - ENCRYPTED OAUTH
// =====================================

function createOAuthClient() {
  const clientId = String(process.env.GOOGLE_CLIENT_ID || "").trim();
  const clientSecret = String(process.env.GOOGLE_CLIENT_SECRET || "").trim();
  const redirectUri = String(
    process.env.GOOGLE_REDIRECT_URI ||
    `${process.env.APP_BASE_URL || `http://localhost:${PORT}`}/auth/google/callback`
  ).trim();

  if (!clientId || !clientSecret) {
    throw new Error("Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in your .env file.");
  }

  return new google.auth.OAuth2(clientId, clientSecret, redirectUri);
}
function createSheetsOAuthClient() {
  const clientId = String(process.env.GOOGLE_CLIENT_ID || "").trim();
  const clientSecret = String(process.env.GOOGLE_CLIENT_SECRET || "").trim();
  const redirectUri = String(
    process.env.GOOGLE_SHEETS_REDIRECT_URI || ""
  ).trim();

  if (!clientId || !clientSecret || !redirectUri) {
    throw new Error(
      "Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_SHEETS_REDIRECT_URI."
    );
  }

  return new google.auth.OAuth2(
    clientId,
    clientSecret,
    redirectUri
  );
}
const CLIENT_DRIVE_STORE_DIR = path.join(__dirname, "data");
const CLIENT_DRIVE_STORE_FILE = path.join(
  CLIENT_DRIVE_STORE_DIR,
  "client-drive-connection.json"
);

function getEncryptionKey() {
  const key = process.env.CLIENT_DRIVE_TOKEN_ENCRYPTION_KEY || "";

  if (!/^[a-f0-9]{64}$/i.test(key)) {
    throw new Error(
      "CLIENT_DRIVE_TOKEN_ENCRYPTION_KEY must be a 64-character hexadecimal key."
    );
  }

  return Buffer.from(key, "hex");
}

function encryptToken(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return [
    iv.toString("hex"),
    cipher.getAuthTag().toString("hex"),
    encrypted.toString("hex")
  ].join(".");
}

function decryptToken(value) {
  const parts = String(value || "").split(".");

  if (parts.length !== 3) {
    throw new Error("Stored Drive token has an invalid format.");
  }

  const [ivHex, tagHex, encryptedHex] = parts;
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    Buffer.from(ivHex, "hex")
  );

  decipher.setAuthTag(Buffer.from(tagHex, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(encryptedHex, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function readDriveConnectionFile() {
  const cached = persistentConnections.get("drive");
  if (cached) return cached;
  if (!fs.existsSync(CLIENT_DRIVE_STORE_FILE)) return null;
  const raw = fs.readFileSync(CLIENT_DRIVE_STORE_FILE, "utf8");
  return JSON.parse(raw);
}

function writeDriveConnectionFile(connection) {
  fs.mkdirSync(CLIENT_DRIVE_STORE_DIR, { recursive: true });
  const tempFile = `${CLIENT_DRIVE_STORE_FILE}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(connection, null, 2), {
    encoding: "utf8",
    mode: 0o600
  });
  fs.renameSync(tempFile, CLIENT_DRIVE_STORE_FILE);
}

async function persistConnection(id, connection) {
  persistentConnections.set(id, connection);
  if (supabase) {
    const { error } = await supabase.from("filehub_connections").upsert({
      id,
      email: connection.email,
      encrypted_refresh_token: connection.encryptedRefreshToken,
      folder_id: connection.folderId || null,
      status: connection.status || "connected",
      connected_at: connection.connectedAt || new Date().toISOString()
    }, { onConflict: "id" });
    if (error) {
      persistentConnections.delete(id);
      throw new Error(`Could not save ${id} OAuth connection to Supabase: ${error.message}`);
    }
  }
}

async function loadPersistentConnections() {
  if (!supabase) {
    console.warn("Supabase credentials are not configured; OAuth connections will use local JSON files.");
    return;
  }

  const { data, error } = await supabase
    .from("filehub_connections")
    .select("id,email,encrypted_refresh_token,folder_id,status,connected_at")
    .in("id", ["sheets", "drive"]);
  if (error) throw new Error(`Could not load OAuth connections from Supabase: ${error.message}`);

  for (const row of data || []) {
    persistentConnections.set(row.id, {
      email: row.email,
      encryptedRefreshToken: row.encrypted_refresh_token,
      folderId: row.folder_id || "",
      status: row.status,
      connectedAt: row.connected_at
    });
  }

  // One-time migration: if Supabase has no record for a connection, import
  // the existing encrypted local JSON token without exposing/decrypting it in logs.
  const localFiles = [
    { id: "sheets", file: SHEETS_TOKEN_FILE },
    { id: "drive", file: CLIENT_DRIVE_STORE_FILE }
  ];
  let migrated = 0;

  for (const item of localFiles) {
    if (persistentConnections.has(item.id) || !fs.existsSync(item.file)) continue;
    try {
      const localConnection = JSON.parse(fs.readFileSync(item.file, "utf8"));
      if (
        !localConnection ||
        localConnection.status !== "connected" ||
        !localConnection.email ||
        !localConnection.encryptedRefreshToken
      ) continue;

      // Verify that the existing encryption key can decrypt this token before saving.
      decryptToken(localConnection.encryptedRefreshToken);
      await persistConnection(item.id, localConnection);
      migrated += 1;
    } catch (migrationError) {
      throw new Error(`Could not migrate local ${item.id} OAuth connection to Supabase: ${migrationError.message}`);
    }
  }

  console.log(`Restored ${persistentConnections.size} OAuth connection(s) from Supabase.`);
  if (migrated > 0) {
    console.log(`Migrated ${migrated} existing local OAuth connection(s) to Supabase.`);
  }
}

async function getClientDriveConnection() {
  const saved = readDriveConnectionFile();
  if (!saved || saved.status !== "connected" || !saved.encryptedRefreshToken) {
    throw new Error("Client Google Drive is not connected. Admin must connect the client account first.");
  }
  return {
    email: saved.email,
    folderId: saved.folderId,
    refreshToken: decryptToken(saved.encryptedRefreshToken)
  };
}

async function saveClientDriveConnection(email, folderId, refreshToken) {
  if (!refreshToken) throw new Error("Google did not provide a refresh token.");
  const connection = {
    email,
    folderId,
    encryptedRefreshToken: encryptToken(refreshToken),
    connectedAt: new Date().toISOString(),
    status: "connected"
  };
  // Keep local development working, and persist a durable copy for Render.
  writeDriveConnectionFile(connection);
  await persistConnection("drive", connection);
}

async function driveClient() {
  const connection = await getClientDriveConnection();
  const oauth = createOAuthClient();

  oauth.setCredentials({
    refresh_token: connection.refreshToken
  });

  return google.drive({
    version: "v3",
    auth: oauth
  });
}

// Validate that the configured folder is accessible
async function validateClientRootFolder(drive, folderId) {
  if (!folderId) {
    throw new Error("CLIENT_DRIVE_ROOT_FOLDER_ID is missing.");
  }

  const result = await drive.files.get({
    fileId: folderId,
    fields: "id,name,mimeType,trashed"
  });

  if (
    result.data.mimeType !== "application/vnd.google-apps.folder" ||
    result.data.trashed
  ) {
    throw new Error("Configured client Drive location is not a valid folder.");
  }

  return result.data;
}

// Create employee's root folder inside Taqbit QLP
async function createDriveFolder(name) {
  const drive = await driveClient();
  const connection = await getClientDriveConnection();

  const safeName = String(name || "")
    .trim()
    .replace(/[\\/]/g, "_");

  if (!safeName) {
    throw new Error("A valid employee name is required.");
  }

  await validateClientRootFolder(drive, connection.folderId);

  const result = await drive.files.create({
    requestBody: {
      name: safeName,
      mimeType: "application/vnd.google-apps.folder",
      parents: [connection.folderId]
    },
    fields: "id,name"
  });

  return result.data.id;
}

async function ensureUserDriveFolder(user) {
  if (!user) throw new Error("User account was not found.");
  if (user.drive_folder_id) return user.drive_folder_id;

  const folderId = await createDriveFolder(user.name);
  await updateUser(user.id, { drive_folder_id: folderId });
  user.drive_folder_id = folderId;
  return folderId;
}

// List direct subfolders of employee folder
async function listUserSubfolders(rootFolderId) {
  const drive = await driveClient();

  if (!rootFolderId) {
    throw new Error("Employee Drive folder is missing.");
  }

  const result = await drive.files.list({
    q: `'${rootFolderId}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false`,
    pageSize: 1000,
    orderBy: "name",
    fields: "files(id,name,mimeType)"
  });

  return result.data.files || [];
}

// Create a subfolder inside employee folder
async function createUserSubfolder(name, parentFolderId) {
  const safeName = String(name || "")
    .trim()
    .replace(/[\\/]/g, "_");

  if (!safeName || safeName.length > 80) {
    throw new Error("Folder name must be between 1 and 80 characters.");
  }

  const drive = await driveClient();

  const result = await drive.files.create({
    requestBody: {
      name: safeName,
      mimeType: "application/vnd.google-apps.folder",
      parents: [parentFolderId]
    },
    fields: "id,name,mimeType"
  });

  return result.data;
}

// =====================================
// CREATE INITIAL ADMIN
// =====================================

async function ensureInitialAdmin() {
  const adminEmail = String(
    process.env.ADMIN_EMAIL || ""
  )
    .trim()
    .toLowerCase();

  const adminPassword =
    process.env.ADMIN_PASSWORD || "";

  if (!adminEmail || !adminPassword) {
    console.warn(
      "ADMIN_EMAIL or ADMIN_PASSWORD is not configured; no initial admin was created."
    );

    return;
  }

  const existing = await findUserByEmail(adminEmail);

  if (existing) {
    console.log(
      "Initial admin account already exists in local JSON database:",
      adminEmail
    );

    return;
  }

  const admin = [
    crypto.randomUUID(), process.env.ADMIN_NAME || "Admin", adminEmail,
    bcrypt.hashSync(adminPassword, 12), "admin", "1", "",
    new Date().toISOString(), "0"
  ];
  await appendRow("Users", admin);
  console.log("Initial admin account created in local JSON database:", adminEmail);
}

// =====================================
// HEALTH CHECK
// =====================================

const clientLogLimiter = rateLimit({ windowMs: 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
app.post("/api/system/client-log", clientLogLimiter, (req, res) => {
  const payload = req.body || {};
  const allowedEvents = new Set(["CLIENT_JS_ERROR", "CLIENT_UNHANDLED_REJECTION", "CLIENT_API_FAILURE"]);
  const event = allowedEvents.has(String(payload.event || "")) ? String(payload.event) : "CLIENT_ERROR";
  logSystemEvent(req, event, {
    level: "ERROR", service: "frontend", statusCode: payload.statusCode || "",
    endpoint: payload.endpoint || "", method: payload.method || "",
    errorCode: payload.errorCode || "", message: payload.message || "Client-side error",
    details: `source=${safeLogText(payload.source || "", 180)}; line=${safeLogText(payload.line || "", 12)}; column=${safeLogText(payload.column || "", 12)}`
  });
  res.status(202).json({ ok: true });
});

app.get("/api/health", async (_req, res) => {
  try {
    const users = await getUsers();
    const files = await getFiles();
    let driveConnected = false;
    try { driveConnected = !!(await getClientDriveConnection()); } catch { driveConnected = false; }
    res.json({
      ok: true,
      database: isSheetsConnected() ? "google-sheets" : "local-json-bootstrap",
      users: users.length,
      files: files.length,
      sheetsConnected: isSheetsConnected(),
      driveConnected
    });
  } catch (error) {
    console.error("Health check failed:", error.message);
    res.status(503).json({ ok: false, database: "unavailable", error: error.message });
  }
});

// =====================================
// AUTH - LOGIN
// =====================================

app.post(
  "/api/auth/login",
  loginLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      const password = String(
        req.body.password || ""
      );

      const user = await findUserByEmail(email);

      if (
        !user ||
        !user.active ||
        !bcrypt.compareSync(
          password,
          user.password_hash
        )
      ) {
        logSystemEvent(req, "LOGIN_FAILED", { level: "WARN", statusCode: 401, service: "auth", email, role: user?.role || "unknown", message: "Invalid credentials or inactive account." });
        await logActivity(req, "LOGIN_FAILED", {
          email,
          name: user?.name || "",
          role: user?.role || "unknown",
          page: "/",
          status: "FAILED",
          details: "Invalid credentials or account disabled."
        });
        return res.status(401).json({
          error: "Invalid email or password, or account disabled."
        });
      }

      setAuthCookie(res, user);
      logSystemEvent(req, "LOGIN_SUCCESS", { level: "INFO", statusCode: 200, service: "auth", user, message: "User authenticated successfully." });
      await logActivity(req, "LOGIN_SUCCESS", {
        user,
        page: user.role === "admin" ? "/admin.html" : "/dashboard.html",
        status: "SUCCESS",
        details: "User authenticated successfully."
      });

      return res.json({
        user: safeUser(user),
        passwordChangePending:
          !!user.password_change_pending
      });

    } catch (error) {
      console.error("Login failed:", error);
      logSystemEvent(req, "LOGIN_SERVICE_ERROR", { level: "ERROR", statusCode: 503, service: "auth", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message });

      return res.status(503).json({
        error: "Login service temporarily unavailable."
      });
    }
  }
);

// =====================================
// AUTH - CHANGE PASSWORD
// =====================================

app.post(
  "/api/auth/change-password",
  requireAuth,
  async (req, res) => {
    try {
      const newPassword = String(
        req.body.newPassword || ""
      );

      const confirmPassword = String(
        req.body.confirmPassword || ""
      );

      if (newPassword.length < 10) {
        return res.status(400).json({
          error: "New password must be at least 10 characters."
        });
      }

      if (
        Buffer.byteLength(newPassword, "utf8") > 72
      ) {
        return res.status(400).json({
          error: "New password is too long for bcrypt (maximum 72 UTF-8 bytes)."
        });
      }

      if (newPassword !== confirmPassword) {
        return res.status(400).json({
          error: "New password and confirmation do not match."
        });
      }

      if (
        bcrypt.compareSync(
          newPassword,
          req.currentUser.password_hash
        )
      ) {
        return res.status(400).json({
          error: "Choose a password different from your current password."
        });
      }

      const newHash = bcrypt.hashSync(
        newPassword,
        12
      );

      // D = password_hash
      // I = password_change_pending

      await updateUser(req.currentUser.id, {
        password_hash: newHash,
        password_change_pending: false
      });

      return res.json({
        ok: true,
        message: "Password changed successfully. Use your new password next time."
      });

    } catch (error) {
      console.error(
        "Change password failed:",
        error
      );

      return res.status(500).json({
        error: "Could not change password. Please try again."
      });
    }
  }
);

// =====================================
// AUTH - LOGOUT
// =====================================

app.post("/api/auth/logout", async (req, res) => {
  try {
    const payload = verifySession(readCookie(req, COOKIE_NAME));
    const user = payload ? await findUserById(payload.uid) : null;
    if (user) {
      await logActivity(req, "LOGOUT", {
        user,
        page: user.role === "admin" ? "/admin.html" : "/dashboard.html",
        status: "SUCCESS",
        details: "User logged out."
      });
    }
  } catch (error) {
    console.error("Logout audit lookup failed:", error.message);
  }
  clearAuthCookie(res);
  res.json({ ok: true });
});

// =====================================
// AUTH - CURRENT USER
// =====================================

app.get("/api/auth/me", async (req, res) => {
  try {
    const payload = verifySession(
      readCookie(req, COOKIE_NAME)
    );

    if (!payload) {
      return res.json({
        user: null
      });
    }

    const user = await findUserById(payload.uid);

    if (!user || !user.active) {
      clearAuthCookie(res);

      return res.json({
        user: null
      });
    }

    return res.json({
      user: safeUser(user)
    });

  } catch (error) {
    console.error(
      "Current-user lookup failed:",
      error
    );

    return res.status(503).json({
      error: "Authentication service temporarily unavailable."
    });
  }
});

// =====================================
// PAGE VIEW AUDIT (login page may be anonymous)
// =====================================

app.post("/api/activity/page", async (req, res) => {
  try {
    const page = String(req.body.page || "").trim();
    const allowedPages = new Set(["login", "admin", "dashboard"]);
    if (!allowedPages.has(page)) return res.status(400).json({ error: "Invalid page." });

    const payload = verifySession(readCookie(req, COOKIE_NAME));
    const user = payload ? await findUserById(payload.uid) : null;
    if (page !== "login" && (!user || !user.active)) {
      return res.status(401).json({ error: "Authentication required." });
    }
    await logActivity(req, "PAGE_VIEW", {
      user: user && user.active ? user : null,
      page: `/${page === "login" ? "" : page === "admin" ? "admin.html" : "dashboard.html"}`,
      status: user ? "AUTHENTICATED" : "ANONYMOUS",
      details: user ? "Page opened." : "Login page opened without an active session."
    });
    return res.json({ ok: true });
  } catch (error) {
    console.error("Page activity logging failed:", error.message);
    return res.status(503).json({ error: "Could not record page activity." });
  }
});

// =====================================
// ADMIN - LIST USERS
// =====================================

app.get(
  "/api/admin/users",
  requireAdmin,
  async (_req, res) => {
    try {
      const [allUsers, activityLogs] = await Promise.all([getUsers(), getActivityLogs(1000)]);
      const users = allUsers
        .filter(user => user.role === "user")
        .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
        .map(user => {
          const userEvents = activityLogs.filter(log => log.actorId === user.id || log.email === user.email);
          return {
            ...safeUser(user),
            lastLoginAt: userEvents.find(log => log.event === "LOGIN_SUCCESS")?.timestamp || "",
            lastLogoutAt: userEvents.find(log => log.event === "LOGOUT")?.timestamp || ""
          };
        });

      return res.json({ users });

    } catch (error) {
      console.error(
        "List users failed:",
        error
      );

      return res.status(503).json({
        error: "Could not load users from the configured database."
      });
    }
  }
);

// =====================================
// ADMIN - ACTIVITY / LOGIN LOGS
// =====================================

app.get("/api/admin/activity-logs", requireAdmin, async (req, res) => {
  try {
    const logs = await getActivityLogs(req.query.limit || 300);
    return res.json({ logs });
  } catch (error) {
    console.error("Activity log retrieval failed:", error);
    return res.status(503).json({ error: "Could not load activity logs." });
  }
});

// =====================================
// ADMIN - CREATE USER
// =====================================

app.post(
  "/api/admin/users",
  requireAdmin,
  async (req, res) => {

    const name = String(
      req.body.name || ""
    ).trim();

    const email = String(
      req.body.email || ""
    )
      .trim()
      .toLowerCase();

    const password = String(
      req.body.password || ""
    );

    if (
      !name ||
      !isValidEmail(email)
    ) {
      return res.status(400).json({
        error: "Enter a valid name and email."
      });
    }

    if (password.length < 10) {
      return res.status(400).json({
        error: "Temporary password must be at least 10 characters."
      });
    }

    if (
      Buffer.byteLength(password, "utf8") > 72
    ) {
      return res.status(400).json({
        error: "Password is too long for bcrypt (maximum 72 UTF-8 bytes)."
      });
    }

    try {
      const existing = await findUserByEmail(email);

      if (existing) {
        return res.status(409).json({
          error: "This email already has an account."
        });
      }

      // Drive is connected separately from Google Sheets. If no client Drive
      // account is connected yet, create the user without a Drive folder;
      // the admin can connect Drive and provision folders afterward.
      let folderId = "";
      try {
        folderId = await createDriveFolder(name);
      } catch (driveError) {
        if (!/not connected/i.test(String(driveError.message || ""))) {
          throw driveError;
        }
        console.warn("User created without a Drive folder; connect client Drive first.");
      }

      const newUser = [
        crypto.randomUUID(),
        name,
        email,
        bcrypt.hashSync(password, 12),
        "user",
        "1",
        folderId,
        new Date().toISOString(),
        "1"
      ];

      await appendRow("Users", newUser);
      await logActivity(req, "USER_CREATED", {
        user: req.currentUser,
        page: "/admin.html",
        status: "SUCCESS",
        details: `Admin created user ${email}.`
      });

      return res.status(201).json({
        user: {
          id: newUser[0],
          name,
          email,
          role: "user",
          active: true,
          createdAt: newUser[7]
        },

        message: folderId
          ? "User created and Google Drive folder prepared."
          : "User created. Connect the client Google Drive to enable file storage."
      });

    } catch (error) {
      console.error(
        "Create user failed:",
        error
      );

      return res.status(500).json({
        error: "Could not create user or Drive folder. Check the Drive connection and server logs."
      });
    }
  }
);
// =====================================
// ADMIN - RESET EMPLOYEE PASSWORD
// =====================================

app.patch(
  "/api/admin/users/:id/password",
  requireAdmin,
  async (req, res) => {
    try {
      const newPassword = String(
        req.body.newPassword || ""
      );

      // Password validation
      if (newPassword.length < 10) {
        return res.status(400).json({
          error: "Password must be at least 10 characters."
        });
      }

      if (Buffer.byteLength(newPassword, "utf8") > 72) {
        return res.status(400).json({
          error: "Password cannot exceed 72 UTF-8 bytes."
        });
      }

      // Find employee
      const user = await findUserById(req.params.id);

      if (!user || user.role !== "user") {
        return res.status(404).json({
          error: "Employee not found."
        });
      }

      if (!user.active) {
        return res.status(400).json({
          error: "This employee account is disabled."
        });
      }

      // Hash new password
      const newPasswordHash = bcrypt.hashSync(
        newPassword,
        12
      );

      // D = password_hash
      // I = password_change_pending
      await updateUser(user.id, {
        password_hash: newPasswordHash,
        password_change_pending: true
      });
      await logActivity(req, "USER_PASSWORD_RESET", {
        user: req.currentUser,
        page: "/admin.html",
        status: "SUCCESS",
        details: `Admin reset the password for ${user.email}. Password value was not recorded.`
      });

      return res.json({
        ok: true,
        message: "Employee password updated successfully. They must change it on their next login."
      });

    } catch (error) {
      console.error(
        "Admin password reset failed:",
        error
      );

      return res.status(500).json({
        error: "Could not update employee password."
      });
    }
  }
);
// =====================================
// ADMIN - ENABLE / DISABLE USER
// =====================================

app.patch(
  "/api/admin/users/:id/status",
  requireAdmin,
  async (req, res) => {
    try {
      const user = await findUserById(req.params.id);

      if (!user || user.role !== "user") {
        return res.status(404).json({
          error: "User not found."
        });
      }

      const nextActive = parseBoolean(req.body.active);
      await updateUser(user.id, { active: nextActive });
      await logActivity(req, nextActive ? "USER_ENABLED" : "USER_DISABLED", {
        user: req.currentUser,
        page: "/admin.html",
        status: "SUCCESS",
        details: `Admin ${nextActive ? "enabled" : "disabled"} ${user.email}.`
      });

      return res.json({
        ok: true
      });

    } catch (error) {
      console.error(
        "Update user status failed:",
        error
      );

      return res.status(500).json({
        error: "Could not update user status."
      });
    }
  }
);

// =====================================
// ADMIN - DELETE USER
// =====================================

app.delete(
  "/api/admin/users/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const user = await findUserById(req.params.id);

      if (!user || user.role !== "user") {
        return res.status(404).json({
          error: "User not found."
        });
      }

      // Deleting a Drive folder permanently deletes descendants owned by the
      // connected Drive account. Do not remove database rows if Drive deletion fails.
      if (user.drive_folder_id) {
        const drive = await driveClient();
        try {
          await drive.files.delete({
            fileId: user.drive_folder_id,
            supportsAllDrives: true
          });
        } catch (driveError) {
          if (Number(driveError.code || driveError.response?.status) !== 404) {
            throw driveError;
          }
        }
      }

      await deleteUserAndFiles(user.id);
      await logActivity(req, "USER_DELETED", {
        user: req.currentUser,
        page: "/admin.html",
        status: "SUCCESS",
        details: `Admin deleted user ${user.email} and their Drive folder.`
      });

      return res.json({ ok: true, driveFolderDeleted: !!user.drive_folder_id });

    } catch (error) {
      console.error(
        "Delete user failed:",
        error
      );

      return res.status(500).json({
        error: "Could not delete user records."
      });
    }
  }
);

// =====================================
// USER - LIST PERSONAL DRIVE FOLDERS
// =====================================

app.get(
  "/api/folders",
  requireAuth,
  async (req, res) => {
    try {
      const user = await findUserById(
        req.currentUser.id
      );

      if (!user || !user.active) {
        return res.status(401).json({ error: "Your account is unavailable." });
      }

      const personalFolderId = await ensureUserDriveFolder(user);
      const folders = await listUserSubfolders(personalFolderId);

      return res.json({
        rootFolder: {
          id: personalFolderId,
          name: "My main folder"
        },

        folders: folders.map(folder => ({
          id: folder.id,
          name: folder.name
        }))
      });

    } catch (error) {
      console.error(
        "List folders failed:",
        error
      );

      return res.status(503).json({
        error: "Could not load your Google Drive folders."
      });
    }
  }
);

// =====================================
// USER - LIST FILES
// =====================================

app.get(
  "/api/files",
  requireAuth,
  async (req, res) => {
    try {
      const files = (await getFiles())
        .filter(file =>
          file.user_id === req.currentUser.id
        )
        .sort((a, b) =>
          String(b.created_at).localeCompare(
            String(a.created_at)
          )
        )
        .map(file => ({
          id: file.id,
          name: file.name,
          mime_type: file.mime_type,
          size: file.size,
          created_at: file.created_at
        }));

      return res.json({
        files
      });

    } catch (error) {
      console.error(
        "List files failed:",
        error
      );

      return res.status(503).json({
        error: "Could not load files from the configured database."
      });
    }
  }
);

// =====================================
// USER - CREATE GOOGLE DRIVE RESUMABLE UPLOAD SESSION
// =====================================

async function resolveUploadDestination(user, body) {
  const personalFolderId = await ensureUserDriveFolder(user);
  const folderMode = String(body.folderMode || "existing");
  let destinationFolderId = personalFolderId;
  let destinationFolderName = "My main folder";

  if (folderMode === "new") {
    const folderName = String(body.newFolderName || "").trim();
    if (!folderName || folderName.length > 80) {
      throw new Error("Folder name must be between 1 and 80 characters.");
    }
    const existingFolders = await listUserSubfolders(personalFolderId);
    if (existingFolders.some(folder => String(folder.name || "").toLowerCase() === folderName.toLowerCase())) {
      const error = new Error("A folder with this name already exists. Select it from Existing folder.");
      error.status = 409;
      throw error;
    }
    const createdFolder = await createUserSubfolder(folderName, personalFolderId);
    destinationFolderId = createdFolder.id;
    destinationFolderName = createdFolder.name;
  } else if (folderMode === "existing") {
    const requestedFolderId = String(body.folderId || personalFolderId);
    if (requestedFolderId === personalFolderId) {
      destinationFolderId = personalFolderId;
    } else {
      const existingFolders = await listUserSubfolders(personalFolderId);
      const allowedFolder = existingFolders.find(folder => folder.id === requestedFolderId);
      if (!allowedFolder) {
        const error = new Error("Selected folder is invalid. Refresh the folder list and try again.");
        error.status = 400;
        throw error;
      }
      destinationFolderId = allowedFolder.id;
      destinationFolderName = allowedFolder.name;
    }
  } else {
    const error = new Error("Invalid folder selection.");
    error.status = 400;
    throw error;
  }

  return { destinationFolderId, destinationFolderName };
}

app.post("/api/files/upload-session", requireAuth, async (req, res) => {
  try {
    const user = await findUserById(req.currentUser.id);
    if (!user || !user.active) {
      return res.status(401).json({ error: "Your account is unavailable." });
    }

    const name = path.basename(String(req.body.name || "")).replace(/[\\/]/g, "_").trim();
    const mimeType = String(req.body.mimeType || "application/octet-stream");
    const size = Number(req.body.size);

    if (!name || name.length > 255) {
      return res.status(400).json({ error: "A valid file name is required (maximum 255 characters)." });
    }
    if (!Number.isSafeInteger(size) || size <= 0 || size > MAX_DRIVE_FILE_SIZE) {
      return res.status(413).json({ error: `File size must be between 1 byte and ${Math.floor(MAX_DRIVE_FILE_SIZE / (1024 * 1024))} MB.` });
    }
    if (!ALLOWED_UPLOAD_MIME.test(mimeType)) {
      return res.status(400).json({ error: "This file type is not allowed." });
    }

    const { destinationFolderId, destinationFolderName } = await resolveUploadDestination(user, req.body);
    const oauth = createOAuthClient();
    const connection = await getClientDriveConnection();
    oauth.setCredentials({ refresh_token: connection.refreshToken });
    const tokenResult = await oauth.getAccessToken();
    const accessToken = typeof tokenResult === "string" ? tokenResult : tokenResult.token;
    if (!accessToken) throw new Error("Could not obtain Google Drive access token.");

    // The browser origin is forwarded so Google's upload endpoint can apply CORS
    // headers to the resumable session used by this same-origin application.
    const origin = String(req.headers.origin || "");
    const response = await oauth.request({
      url: "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable",
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json; charset=UTF-8",
        "X-Upload-Content-Type": mimeType,
        "X-Upload-Content-Length": String(size),
        ...(origin ? { Origin: origin } : {})
      },
      data: {
        name,
        mimeType,
        parents: [destinationFolderId]
      },
      validateStatus: status => status >= 200 && status < 300
    });

    const sessionUrl = response.headers.location || response.headers.Location;
    if (!sessionUrl || !String(sessionUrl).startsWith("https://www.googleapis.com/")) {
      throw new Error("Google Drive did not return a valid resumable upload session.");
    }

    const uploadProof = signSession({
      uid: user.id,
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 6,
      purpose: "drive-upload-complete",
      folderId: destinationFolderId,
      folderName: destinationFolderName,
      name,
      mimeType,
      size,
      nonce: crypto.randomUUID()
    });

    logSystemEvent(req, "DRIVE_UPLOAD_SESSION_CREATED", { level: "INFO", statusCode: 200, service: "google-drive", user, message: "Resumable upload session created.", details: `name=${name}; size=${size}; mimeType=${mimeType}` });
    return res.json({
      ok: true,
      sessionUrl,
      uploadProof,
      chunkSize: 8 * 1024 * 1024,
      destinationFolder: destinationFolderName
    });
  } catch (error) {
    console.error("Create upload session failed:", error.message);
    logSystemEvent(req, "DRIVE_UPLOAD_SESSION_FAILED", { level: "ERROR", statusCode: error.status || 500, service: "google-drive", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message });
    return res.status(error.status || 500).json({ error: error.message || "Could not start Google Drive upload." });
  }
});

// =====================================
// USER - FINALIZE GOOGLE DRIVE UPLOAD AND SAVE SHEETS METADATA
// =====================================

app.post("/api/files/upload-complete", requireAuth, async (req, res) => {
  try {
    const proof = verifySession(String(req.body.uploadProof || ""));
    if (!proof || proof.purpose !== "drive-upload-complete" || proof.uid !== req.currentUser.id) {
      return res.status(403).json({ error: "Upload authorization expired. Please start the upload again." });
    }

    const driveFileId = String(req.body.driveFileId || "");
    if (!driveFileId || driveFileId.length > 256) {
      return res.status(400).json({ error: "Google Drive file ID is missing." });
    }

    const drive = await driveClient();
    const result = await drive.files.get({
      fileId: driveFileId,
      fields: "id,name,mimeType,size,parents,trashed"
    });
    const uploaded = result.data;

    if (uploaded.trashed || !(uploaded.parents || []).includes(proof.folderId)) {
      return res.status(403).json({ error: "Uploaded file does not belong to the selected folder." });
    }
    if (String(uploaded.size || "") !== String(proof.size)) {
      return res.status(400).json({ error: "Uploaded file size does not match the selected file." });
    }

    const existing = (await getFiles()).find(item => item.drive_file_id === driveFileId && item.user_id === req.currentUser.id);
    if (existing) {
      return res.json({ ok: true, message: "File is already saved.", destinationFolder: proof.folderName, file: { id: existing.id, name: existing.name, size: existing.size, mimeType: existing.mime_type } });
    }

    const fileId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    await appendRow("Files", [
      fileId,
      req.currentUser.id,
      uploaded.name || proof.name,
      uploaded.mimeType || proof.mimeType,
      String(Number(uploaded.size || proof.size)),
      uploaded.id,
      createdAt
    ]);

    logSystemEvent(req, "DRIVE_UPLOAD_COMPLETED", { level: "INFO", statusCode: 201, service: "google-drive", message: "Drive upload verified and file metadata saved.", details: `fileId=${fileId}; name=${uploaded.name || proof.name}; size=${uploaded.size || proof.size}` });
    return res.status(201).json({
      ok: true,
      message: "File uploaded successfully.",
      destinationFolder: proof.folderName,
      file: { id: fileId, name: uploaded.name || proof.name, size: Number(uploaded.size || proof.size), mimeType: uploaded.mimeType || proof.mimeType }
    });
  } catch (error) {
    console.error("Finalize upload failed:", error);
    logSystemEvent(req, "DRIVE_UPLOAD_FINALIZE_FAILED", { level: "ERROR", statusCode: 500, service: "google-drive-or-sheets", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message });
    return res.status(500).json({ error: "Upload completed in Drive, but saving its details failed. " + error.message });
  }
});


// =====================================
// USER - DELETE OWN FILE FROM GOOGLE DRIVE AND DATABASE
// =====================================

async function removeFileRecord(fileId) {
  if (isSheetsConnected()) {
    const sheets = await getSheetsApi();
    const [rows, metadata] = await Promise.all([
      readSheetRows("Files", "A2:G"),
      sheets.spreadsheets.get({
        spreadsheetId: getSpreadsheetId(),
        fields: "sheets.properties(sheetId,title)"
      })
    ]);
    const index = rows.findIndex(row => String(row[0] || "") === String(fileId));
    if (index < 0) throw new Error("File record not found in Google Sheets.");
    const filesSheet = (metadata.data.sheets || []).find(item => item.properties.title === "Files");
    if (!filesSheet) throw new Error("Google Sheet tab 'Files' was not found.");
    await sheets.spreadsheets.batchUpdate({
      spreadsheetId: getSpreadsheetId(),
      requestBody: { requests: [{ deleteDimension: {
        range: { sheetId: filesSheet.properties.sheetId, dimension: "ROWS", startIndex: index + 1, endIndex: index + 2 }
      }}] }
    });
    return;
  }

  const db = readLocalDatabase();
  db.files = db.files.filter(item => String(item.id) !== String(fileId));
  writeLocalDatabase(db);
}

app.delete("/api/files/:id", requireAuth, async (req, res) => {
  try {
    const file = (await getFiles()).find(item =>
      item.id === req.params.id && item.user_id === req.currentUser.id
    );
    if (!file) return res.status(404).json({ error: "File not found." });
    if (!file.drive_file_id) return res.status(400).json({ error: "Google Drive file ID is missing." });

    const drive = await driveClient();
    try {
      await drive.files.delete({ fileId: file.drive_file_id });
    } catch (driveError) {
      // A file already removed from Drive can still have a stale Sheets row.
      if (Number(driveError.code || driveError.response?.status) !== 404) throw driveError;
    }

    await removeFileRecord(file.id);
    return res.json({ ok: true, message: "File deleted from Google Drive and FileHub." });
  } catch (error) {
    console.error("Delete file failed:", error);
    return res.status(500).json({ error: "Could not delete the file from Google Drive. " + (error.message || "") });
  }
});

// =====================================
// USER - DOWNLOAD OWN FILE
// =====================================

app.get(
  "/api/files/:id/download",
  requireAuth,
  async (req, res) => {
    try {
      const files = await getFiles();

      // User can download only their own files.
      const file = files.find(item =>
        item.id === req.params.id &&
        item.user_id === req.currentUser.id
      );

      if (!file) {
        return res.status(404).json({
          error: "File not found."
        });
      }

      const drive = await driveClient();

      const response = await drive.files.get(
        {
          fileId: file.drive_file_id,
          alt: "media"
        },
        {
          responseType: "stream"
        }
      );

      res.setHeader(
        "Content-Disposition",
        `attachment; filename*=UTF-8''${encodeURIComponent(file.name)}`
      );

      res.setHeader(
        "Content-Type",
        file.mime_type ||
        "application/octet-stream"
      );

      response.data.pipe(res);

    } catch (error) {

      console.error(
        "Download failed:",
        error
      );

      return res.status(500).json({
        error: "Could not download file from Drive."
      });
    }
  }
);
// =====================================
// GOOGLE SHEETS OAUTH - SEPARATE CONNECTION
// =====================================

const SHEETS_TOKEN_FILE = path.join(
  __dirname,
  "data",
  "client-sheets-connection.json"
);

async function saveSheetsConnection(email, refreshToken) {
  if (!refreshToken) throw new Error("Google did not provide a Sheets refresh token.");
  fs.mkdirSync(LOCAL_DATA_DIR, { recursive: true });
  const connection = {
    email,
    encryptedRefreshToken: encryptToken(refreshToken),
    connectedAt: new Date().toISOString(),
    status: "connected"
  };
  const tempFile = `${SHEETS_TOKEN_FILE}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(connection, null, 2), {
    encoding: "utf8",
    mode: 0o600
  });
  fs.renameSync(tempFile, SHEETS_TOKEN_FILE);
  await persistConnection("sheets", connection);
}

function readSheetsConnection() {
  const cached = persistentConnections.get("sheets");
  if (cached) return cached;
  try {
    return JSON.parse(fs.readFileSync(SHEETS_TOKEN_FILE, "utf8"));
  } catch {
    return null;
  }
}

function isSheetsConnected() {
  const saved = readSheetsConnection();
  return !!(saved && saved.status === "connected" && saved.encryptedRefreshToken);
}

function getSpreadsheetId() {
  const id = String(process.env.GOOGLE_SHEETS_SPREADSHEET_ID || "").trim();
  if (!id) throw new Error("GOOGLE_SHEETS_SPREADSHEET_ID is missing in .env.");
  return id;
}

async function getSheetsApi() {
  const saved = readSheetsConnection();
  if (!saved || saved.status !== "connected" || !saved.encryptedRefreshToken) {
    throw new Error("Google Sheets is not connected. Admin must connect it first.");
  }
  const oauth = createSheetsOAuthClient();
  oauth.setCredentials({ refresh_token: decryptToken(saved.encryptedRefreshToken) });
  return google.sheets({ version: "v4", auth: oauth });
}

async function readSheetRows(tab, columnsRange) {
  try {
    const sheets = await getSheetsApi();
    const result = await sheets.spreadsheets.values.get({
      spreadsheetId: getSpreadsheetId(),
      range: `'${tab}'!${columnsRange}`,
      valueRenderOption: "UNFORMATTED_VALUE"
    });
    return result.data.values || [];
  } catch (error) {
    logSystemEvent(null, "GOOGLE_SHEETS_READ_FAILED", { level: "ERROR", service: "google-sheets", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message, details: `tab=${tab}; range=${columnsRange}` });
    throw error;
  }
}

// Start Sheets authorization
app.get("/auth/google/sheets", requireAdmin, (req, res) => {
  try {
    const oauth = createSheetsOAuthClient();

    const state = signSession({
      uid: req.currentUser.id,
      exp: Math.floor(Date.now() / 1000) + 10 * 60
    });

    const url = oauth.generateAuthUrl({
      access_type: "offline",
      prompt: "consent",
      include_granted_scopes: true,
      state,
      scope: [
        "openid",
        "email",
        "https://www.googleapis.com/auth/spreadsheets"
      ]
    });

    res.redirect(url);
  } catch (error) {
    console.error("Sheets OAuth start failed:", error);
    res.status(500).send("Could not start Google Sheets connection.");
  }
});

// Sheets authorization callback
app.get("/auth/google/sheets/callback", async (req, res) => {
  try {
    if (req.query.error) {
      return res.status(400).send("Google Sheets connection was cancelled.");
    }

    const state = verifySession(String(req.query.state || ""));

    if (!state || !state.uid || !req.query.code) {
      return res.status(400).send("Invalid or expired Sheets OAuth request.");
    }

    const adminUser = await findUserById(state.uid);

    if (!adminUser || adminUser.role !== "admin" || !adminUser.active) {
      return res.status(403).send("Only an active admin can connect Google Sheets.");
    }

    const oauth = createSheetsOAuthClient();
    const { tokens } = await oauth.getToken(String(req.query.code));

    if (!tokens.refresh_token) {
      throw new Error(
        "No refresh token received. Revoke this app's access in your Google Account and reconnect."
      );
    }

    oauth.setCredentials(tokens);

    const oauth2 = google.oauth2({ version: "v2", auth: oauth });
    const profile = await oauth2.userinfo.get();
    const email = String(profile.data.email || "").trim().toLowerCase();

    const spreadsheetId = String(
      process.env.GOOGLE_SHEETS_SPREADSHEET_ID || ""
    ).trim();

    if (!spreadsheetId) {
      throw new Error("GOOGLE_SHEETS_SPREADSHEET_ID is missing in .env.");
    }

    // Verify that this Google account can access the selected Sheet.
    const sheets = google.sheets({ version: "v4", auth: oauth });

    const result = await sheets.spreadsheets.get({
      spreadsheetId,
      fields: "spreadsheetId,properties.title,sheets.properties(sheetId,title)"
    });

    const tabNames = new Set((result.data.sheets || []).map(item => item.properties.title));
    console.log("Google Sheet ID:", result.data.spreadsheetId);
console.log("Google Sheet Title:", result.data.properties?.title);
console.log("Google Sheet Tabs:", [...tabNames]);
    if (!tabNames.has("Users") || !tabNames.has("Files")) {
      throw new Error("Client Sheet must contain both tabs: Users and Files.");
    }

    const [usersHeaderResult, filesHeaderResult] = await Promise.all([
      sheets.spreadsheets.values.get({ spreadsheetId, range: "'Users'!A1:I1" }),
      sheets.spreadsheets.values.get({ spreadsheetId, range: "'Files'!A1:G1" })
    ]);
    const expectedUsersHeader = ["id", "name", "email", "password_hash", "role", "active", "drive_folder_id", "created_at", "password_change_pending"];
    const expectedFilesHeader = ["id", "user_id", "name", "mime_type", "size", "drive_file_id", "created_at"];
    const actualUsersHeader = (usersHeaderResult.data.values || [[]])[0] || [];
    const actualFilesHeader = (filesHeaderResult.data.values || [[]])[0] || [];
    if (expectedUsersHeader.some((value, index) => String(actualUsersHeader[index] || "").trim() !== value) ||
        expectedFilesHeader.some((value, index) => String(actualFilesHeader[index] || "").trim() !== value)) {
      throw new Error("Users or Files tab headers do not match the required FileHub columns. Check row 1 of both tabs.");
    }

    await saveSheetsConnection(email, tokens.refresh_token);

    // The new client Sheet starts empty. Copy only the configured bootstrap admin;
    // old local employee/file records are deliberately not imported.
    const sheetUsers = await getUsers();
    const adminAlreadyPresent = sheetUsers.some(user => user.email === adminUser.email);
    if (!adminAlreadyPresent) {
      await appendRow("Users", [
        adminUser.id, adminUser.name, adminUser.email, adminUser.password_hash,
        adminUser.role, adminUser.active ? "1" : "0", adminUser.drive_folder_id || "",
        adminUser.created_at || new Date().toISOString(),
        adminUser.password_change_pending ? "1" : "0"
      ]);
    }

    return res.send(
      `Google Sheets connected successfully. Sheet: ${result.data.properties.title}. Account: ${email}. You can close this tab.`
    );
  } catch (error) {
    console.error("Sheets OAuth callback failed:", error.message);
    return res.status(500).send(
      `Google Sheets connection failed: ${error.message}`
    );
  }
});
// =====================================
// GOOGLE DRIVE OAUTH
// =====================================


// =====================================
// ADMIN - CONNECT CLIENT GOOGLE DRIVE
// =====================================

app.get("/auth/google", requireAdmin, async (req, res) => {
  try {
    const oauth = createOAuthClient();

    const statePayload = {
      uid: req.currentUser.id,
      exp: Math.floor(Date.now() / 1000) + 10 * 60
    };

    const state = signSession(statePayload);

    const url = oauth.generateAuthUrl({
      access_type: "offline",
      prompt: "consent",
      include_granted_scopes: true,
      state,
      scope: [
        "openid",
        "email",
        "https://www.googleapis.com/auth/drive"
      ]
    });

    res.redirect(url);

  } catch (error) {
    console.error("Drive OAuth start failed:", error);
    res.status(500).send("Could not start Google Drive connection.");
  }
});

app.get("/auth/google/callback", async (req, res) => {
  try {
    if (req.query.error) {
      return res.status(400).send("Google Drive connection was cancelled.");
    }

    // Validate the signed state and confirm that the initiating account is still an admin.
    const state = verifySession(String(req.query.state || ""));
    if (!state || !state.uid || !req.query.code) {
      return res.status(400).send("Invalid or expired Google OAuth request. Please reconnect from the admin panel.");
    }

    const adminUser = await findUserById(state.uid);
    if (!adminUser || adminUser.role !== "admin" || !adminUser.active) {
      return res.status(403).send("Only an active admin can connect Google Drive.");
    }

    const oauth = createOAuthClient();
    const { tokens } = await oauth.getToken(String(req.query.code));

    if (!tokens.refresh_token) {
      throw new Error(
        "Google did not return a refresh token. Remove this app from your Google Account third-party access and reconnect using the admin panel."
      );
    }

    oauth.setCredentials(tokens);

    const oauth2 = google.oauth2({ version: "v2", auth: oauth });
    const profile = await oauth2.userinfo.get();
    const clientEmail = String(profile.data.email || "").trim().toLowerCase();

    if (!clientEmail) {
      throw new Error("Could not identify the connected Google account.");
    }

    const drive = google.drive({ version: "v3", auth: oauth });

    // If no root folder ID is configured, create the FileHub root folder automatically
    // in the Google Drive account that was just authorized.
    let rootFolderId = String(process.env.CLIENT_DRIVE_ROOT_FOLDER_ID || "").trim();

    if (rootFolderId) {
      await validateClientRootFolder(drive, rootFolderId);
    } else {
      const rootResult = await drive.files.create({
        requestBody: {
          name: "Personal FileHub",
          mimeType: "application/vnd.google-apps.folder"
        },
        fields: "id,name"
      });
      rootFolderId = rootResult.data.id;
      console.log(`Created Personal FileHub root folder in ${clientEmail}: ${rootFolderId}`);
    }

    // Save the authorized Drive connection before provisioning employee folders.
    await saveClientDriveConnection(clientEmail, rootFolderId, tokens.refresh_token);

    const pendingUsers = (await getUsers()).filter(
      user => user.role === "user" && user.active && !user.drive_folder_id
    );

    let createdCount = 0;
    for (const pendingUser of pendingUsers) {
      try {
        const employeeFolderId = await createDriveFolder(pendingUser.name);
        await updateUser(pendingUser.id, { drive_folder_id: employeeFolderId });
        createdCount += 1;
        console.log(`Drive folder created for ${pendingUser.email}`);
      } catch (provisionError) {
        console.error(
          `Could not create Drive folder for ${pendingUser.email}:`,
          provisionError.message
        );
      }
    }

    res.send(`
      <!doctype html>
      <html>
      <head><title>Drive Connected</title></head>
      <body style="font-family:Arial;padding:40px">
        <h2>Google Drive connected successfully</h2>
        <p>Connected account: ${clientEmail.replace(/[&<>"']/g, "")}</p>
        <p>Personal FileHub root folder is ready. Employee folders created: ${createdCount}.</p>
        <a href="/admin.html">Return to Admin Panel</a>
      </body>
      </html>
    `);
  } catch (error) {
    console.error("Google OAuth callback failed:", error);
    const safeMessage = String(error.message || "Unknown error").replace(/[&<>"']/g, "");
    res.status(500).send(`
      <!doctype html>
      <html>
      <head><title>Drive Connection Failed</title></head>
      <body style="font-family:Arial;padding:40px">
        <h2>Google Drive connection failed</h2>
        <p>${safeMessage}</p>
        <p>Check the server terminal for the full error, then reconnect from the admin panel.</p>
        <a href="/admin.html">Return to Admin Panel</a>
      </body>
      </html>
    `);
  }
});

app.get("/api/admin/drive/status", requireAdmin, async (_req, res) => {
  try {
    const connection = await getClientDriveConnection();

    res.json({
      connected: true,
      email: connection.email,
      folderId: connection.folderId
    });

  } catch {
    res.json({ connected: false });
  }
});


// =====================================
// GLOBAL ERROR HANDLER
// =====================================

app.use((error, req, res, _next) => {

  console.error(error);
  logSystemEvent(req, "UNHANDLED_BACKEND_ERROR", { level: "ERROR", statusCode: 500, service: "backend", errorCode: error.code || error.errors?.[0]?.reason || "", message: error.message });

  res.status(500).json({
    error: "Unexpected server error."
  });

});

// =====================================
// START SERVER
// =====================================

async function start() {

  try {

    ensureLocalDatabase();
    await loadPersistentConnections();
    await ensureInitialAdmin();

    app.listen(PORT, () => {

      console.log(
        `FileHub running at http://localhost:${PORT} (${isSheetsConnected() ? "Google Sheets database" : "local JSON bootstrap database; connect Sheets"})`
      );

    });

  } catch (error) {

    console.error(
      "FileHub startup failed. Check Supabase credentials/table, local data folder, environment variables and Google OAuth configuration.",
      error
    );

    process.exit(1);
  }
}

start();
