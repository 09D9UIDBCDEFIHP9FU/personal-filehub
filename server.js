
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

const app = express();
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);
const SPREADSHEET_ID = process.env.GOOGLE_SHEETS_SPREADSHEET_ID;

const SERVICE_ACCOUNT_FILE =
  process.env.GOOGLE_APPLICATION_CREDENTIALS ||
  (process.env.NODE_ENV === "production"
    ? "/etc/secrets/google-service-account.json"
    : path.join(__dirname, "google-service-account.json"));

const SESSION_SECRET = process.env.SESSION_SECRET || "";
const COOKIE_NAME = "filehub_auth";
const SESSION_TTL_SECONDS = 8 * 60 * 60;

if (!SPREADSHEET_ID) {
  throw new Error(
    "Missing GOOGLE_SHEETS_SPREADSHEET_ID environment variable."
  );
}

if (!fs.existsSync(SERVICE_ACCOUNT_FILE)) {
  throw new Error(
    `Google service account JSON file not found at: ${SERVICE_ACCOUNT_FILE}`
  );
}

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

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

// =====================================
// MULTER UPLOAD CONFIGURATION
// =====================================

const uploadLimitMb = Math.max(
  1,
  Number(process.env.MAX_FILE_SIZE_MB || 500)
);

const upload = multer({
  storage: multer.memoryStorage(),

  limits: {
    fileSize: uploadLimitMb * 1024 * 1024
  },

  fileFilter: (_req, file, cb) => {
    const allowed =
      /^(video\/|image\/|application\/pdf|application\/msword|application\/vnd\.openxmlformats-officedocument\.|text\/plain)/i.test(
        file.mimetype
      );

    cb(
      allowed ? null : new Error("This file type is not allowed."),
      allowed
    );
  }
});

// =====================================
// GOOGLE SHEETS DATABASE
// =====================================

const sheetsAuth = new google.auth.GoogleAuth({
  keyFile: SERVICE_ACCOUNT_FILE,
  scopes: ["https://www.googleapis.com/auth/spreadsheets"]
});

const sheets = google.sheets({
  version: "v4",
  auth: sheetsAuth
});

const SHEETS_CACHE_TTL_MS = 3000;
const sheetCache = new Map();

function parseBoolean(value) {
  return (
    value === true ||
    value === 1 ||
    String(value).toLowerCase() === "true" ||
    String(value) === "1"
  );
}

// =====================================
// USER DATA
// =====================================

function makeUser(row, rowNumber) {
  return {
    id: String(row[0] || ""),
    name: String(row[1] || ""),
    email: String(row[2] || "").toLowerCase(),
    password_hash: String(row[3] || ""),
    role: String(row[4] || "user"),
    active: parseBoolean(row[5]),
    drive_folder_id: String(row[6] || ""),
    created_at: String(row[7] || ""),
    password_change_pending: parseBoolean(row[8]),
    rowNumber
  };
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

// =====================================
// FILE DATA
// =====================================

function makeFile(row, rowNumber) {
  return {
    id: String(row[0] || ""),
    user_id: String(row[1] || ""),
    name: String(row[2] || ""),
    mime_type: String(row[3] || "application/octet-stream"),
    size: Number(row[4] || 0),
    drive_file_id: String(row[5] || ""),
    created_at: String(row[6] || ""),
    rowNumber
  };
}

// =====================================
// GOOGLE SHEETS READ
// =====================================

async function readRows(tab, columns) {
  const cacheKey = `${tab}:${columns}`;
  const now = Date.now();
  const cached = sheetCache.get(cacheKey);

  if (cached && cached.expiresAt > now && cached.rows) {
    return cached.rows;
  }

  if (cached && cached.pending) {
    return cached.pending;
  }

  const pending = sheets.spreadsheets.values
    .get({
      spreadsheetId: SPREADSHEET_ID,
      range: `${tab}!A2:${columns}`,
      valueRenderOption: "UNFORMATTED_VALUE"
    })
    .then(response => {
      const rows = (response.data.values || [])
        .map((row, index) => ({
          row,
          rowNumber: index + 2
        }))
        .filter(item =>
          item.row.some(value => String(value ?? "").trim() !== "")
        );

      sheetCache.set(cacheKey, {
        rows,
        expiresAt: Date.now() + SHEETS_CACHE_TTL_MS
      });

      return rows;
    })
    .catch(error => {
      sheetCache.delete(cacheKey);
      throw error;
    });

  sheetCache.set(cacheKey, {
    pending,
    expiresAt: 0
  });

  return pending;
}

function invalidateSheetCache(tab) {
  for (const key of sheetCache.keys()) {
    if (key.startsWith(`${tab}:`)) {
      sheetCache.delete(key);
    }
  }
}

// =====================================
// GOOGLE SHEETS WRITE
// =====================================

async function appendRow(tab, values) {
  await sheets.spreadsheets.values.append({
    spreadsheetId: SPREADSHEET_ID,
    range: `${tab}!A:${tab === "Users" ? "I" : "G"}`,
    valueInputOption: "RAW",
    insertDataOption: "INSERT_ROWS",
    requestBody: {
      values: [values]
    }
  });

  invalidateSheetCache(tab);
}

async function updateCell(tab, cell, value) {
  await sheets.spreadsheets.values.update({
    spreadsheetId: SPREADSHEET_ID,
    range: `${tab}!${cell}`,
    valueInputOption: "RAW",
    requestBody: {
      values: [[value]]
    }
  });

  invalidateSheetCache(tab);
}

async function clearRanges(ranges) {
  if (!ranges.length) return;

  await sheets.spreadsheets.values.batchClear({
    spreadsheetId: SPREADSHEET_ID,
    requestBody: {
      ranges
    }
  });

  for (const range of ranges) {
    const tab = range.split("!")[0];
    invalidateSheetCache(tab);
  }
}

// =====================================
// DATABASE HELPERS
// =====================================

async function getUsers() {
  const rows = await readRows("Users", "I");

  return rows.map(item =>
    makeUser(item.row, item.rowNumber)
  );
}

async function getFiles() {
  const rows = await readRows("Files", "G");

  return rows.map(item =>
    makeFile(item.row, item.rowNumber)
  );
}

async function findUserByEmail(email) {
  const normalized = String(email || "")
    .trim()
    .toLowerCase();

  const users = await getUsers();

  return users.find(user => user.email === normalized) || null;
}

async function findUserById(id) {
  const users = await getUsers();

  return users.find(user => user.id === String(id)) || null;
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
// GOOGLE DRIVE OAUTH CLIENT
// =====================================

function driveClient() {
  const {
    GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET,
    GOOGLE_REDIRECT_URI,
    GOOGLE_REFRESH_TOKEN
  } = process.env;

  if (
    !GOOGLE_CLIENT_ID ||
    !GOOGLE_CLIENT_SECRET ||
    !GOOGLE_REFRESH_TOKEN
  ) {
    throw new Error(
      "Google Drive is not configured. Add OAuth credentials and refresh token to Render Environment."
    );
  }

  const oauth = new google.auth.OAuth2(
    GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET,
    GOOGLE_REDIRECT_URI
  );

  oauth.setCredentials({
    refresh_token: GOOGLE_REFRESH_TOKEN
  });

  return google.drive({
    version: "v3",
    auth: oauth
  });
}

// =====================================
// CREATE USER'S ROOT DRIVE FOLDER
// =====================================

async function createDriveFolder(name) {
  const drive = driveClient();

  const safeName = String(name || "")
    .trim()
    .replace(/[\\/]/g, "_");

  if (!safeName) {
    throw new Error(
      "A valid user name is required to create the Drive folder."
    );
  }

  const metadata = {
    name: safeName,
    mimeType: "application/vnd.google-apps.folder"
  };

  if (process.env.GOOGLE_DRIVE_ROOT_FOLDER_ID) {
    metadata.parents = [
      process.env.GOOGLE_DRIVE_ROOT_FOLDER_ID
    ];
  }

  const result = await drive.files.create({
    requestBody: metadata,
    fields: "id,name"
  });

  return result.data.id;
}

// =====================================
// LIST USER'S EXISTING SUBFOLDERS
// =====================================

async function listUserSubfolders(rootFolderId) {
  if (!rootFolderId) {
    throw new Error(
      "User Drive folder is not configured."
    );
  }

  const drive = driveClient();

  const result = await drive.files.list({
    q: `'${rootFolderId}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false`,
    pageSize: 1000,
    orderBy: "name",
    fields: "files(id,name,mimeType)"
  });

  return result.data.files || [];
}

// =====================================
// CREATE NEW USER SUBFOLDER
// =====================================

async function createUserSubfolder(name, parentFolderId) {
  const safeName = String(name || "")
    .trim()
    .replace(/[\\/]/g, "_");

  if (!safeName || safeName.length > 80) {
    throw new Error(
      "Folder name must be between 1 and 80 characters."
    );
  }

  if (!parentFolderId) {
    throw new Error(
      "User Drive folder is not configured."
    );
  }

  const drive = driveClient();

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
// UPLOAD FILE TO GOOGLE DRIVE
// =====================================

async function uploadToDrive(file, folderId) {
  const drive = driveClient();

  const { Readable } = require("stream");

  const result = await drive.files.create({
    requestBody: {
      name: path
        .basename(file.originalname)
        .replace(/[\\/]/g, "_"),
      parents: [folderId]
    },

    media: {
      mimeType: file.mimetype,
      body: Readable.from(file.buffer)
    },

    fields: "id,name,mimeType,size,webViewLink"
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
      "Initial admin account already exists in Google Sheets:",
      adminEmail
    );

    return;
  }

  const admin = [
    crypto.randomUUID(),
    process.env.ADMIN_NAME || "Admin",
    adminEmail,
    bcrypt.hashSync(adminPassword, 12),
    "admin",
    "1",
    "",
    new Date().toISOString(),
    "0"
  ];

  await appendRow("Users", admin);

  console.log(
    "Initial admin account created in Google Sheets:",
    adminEmail
  );
}

// =====================================
// HEALTH CHECK
// =====================================

app.get("/api/health", async (_req, res) => {
  try {
    await sheets.spreadsheets.values.get({
      spreadsheetId: SPREADSHEET_ID,
      range: "Users!A1:I1"
    });

    res.json({
      ok: true,
      database: "google-sheets",
      driveConfigured: !!(
        process.env.GOOGLE_CLIENT_ID &&
        process.env.GOOGLE_REFRESH_TOKEN
      )
    });

  } catch (error) {
    console.error(
      "Health check failed:",
      error.message
    );

    res.status(503).json({
      ok: false,
      database: "unavailable"
    });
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
        return res.status(401).json({
          error: "Invalid email or password, or account disabled."
        });
      }

      setAuthCookie(res, user);

      return res.json({
        user: safeUser(user),
        passwordChangePending:
          !!user.password_change_pending
      });

    } catch (error) {
      console.error("Login failed:", error);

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

      await sheets.spreadsheets.values.batchUpdate({
        spreadsheetId: SPREADSHEET_ID,

        requestBody: {
          valueInputOption: "RAW",

          data: [
            {
              range: `Users!D${req.currentUser.rowNumber}`,
              values: [[newHash]]
            },
            {
              range: `Users!I${req.currentUser.rowNumber}`,
              values: [["0"]]
            }
          ]
        }
      });

      invalidateSheetCache("Users");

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

app.post("/api/auth/logout", (_req, res) => {
  clearAuthCookie(res);

  res.json({
    ok: true
  });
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
// ADMIN - LIST USERS
// =====================================

app.get(
  "/api/admin/users",
  requireAdmin,
  async (_req, res) => {
    try {
      const users = (await getUsers())
        .filter(user => user.role === "user")
        .sort((a, b) =>
          String(b.created_at).localeCompare(
            String(a.created_at)
          )
        )
        .map(safeUser);

      return res.json({
        users
      });

    } catch (error) {
      console.error(
        "List users failed:",
        error
      );

      return res.status(503).json({
        error: "Could not load users from Google Sheets."
      });
    }
  }
);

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
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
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

      // Each employee gets their own Google Drive root folder.
      const folderId = await createDriveFolder(name);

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

      return res.status(201).json({
        user: {
          id: newUser[0],
          name,
          email,
          role: "user",
          active: true,
          createdAt: newUser[7]
        },

        message:
          "User created and Google Drive folder prepared."
      });

    } catch (error) {
      console.error(
        "Create user failed:",
        error
      );

      return res.status(500).json({
        error:
          "Could not create user or Drive folder. " +
          error.message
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
      await sheets.spreadsheets.values.batchUpdate({
        spreadsheetId: SPREADSHEET_ID,

        requestBody: {
          valueInputOption: "RAW",

          data: [
            {
              range: `Users!D${user.rowNumber}`,
              values: [[newPasswordHash]]
            },
            {
              range: `Users!I${user.rowNumber}`,
              values: [["1"]]
            }
          ]
        }
      });

      // Clear cached user data
      invalidateSheetCache("Users");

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

      await updateCell(
        "Users",
        `F${user.rowNumber}`,
        req.body.active ? "1" : "0"
      );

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

      const files = await getFiles();

      const ranges = [
        `Users!A${user.rowNumber}:I${user.rowNumber}`
      ];

      for (const file of files) {
        if (file.user_id === user.id) {
          ranges.push(
            `Files!A${file.rowNumber}:G${file.rowNumber}`
          );
        }
      }

      await clearRanges(ranges);

      return res.json({
        ok: true
      });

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

      if (
        !user ||
        !user.active ||
        !user.drive_folder_id
      ) {
        return res.status(400).json({
          error: "Your personal Drive folder is not configured."
        });
      }

      const folders = await listUserSubfolders(
        user.drive_folder_id
      );

      return res.json({
        rootFolder: {
          id: user.drive_folder_id,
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
        error: "Could not load files from Google Sheets."
      });
    }
  }
);

// =====================================
// USER - UPLOAD FILE TO SELECTED DRIVE FOLDER
// =====================================

app.post(
  "/api/files/upload",
  requireAuth,
  (req, res) => {

    upload.single("file")(
      req,
      res,
      async error => {

        if (error) {
          return res.status(400).json({
            error: error.message
          });
        }

        if (!req.file) {
          return res.status(400).json({
            error: "Choose a file first."
          });
        }

        try {
          const user = await findUserById(
            req.currentUser.id
          );

          if (
            !user ||
            !user.active ||
            !user.drive_folder_id
          ) {
            return res.status(400).json({
              error: "Your personal Drive folder is not configured."
            });
          }

          const folderMode = String(
            req.body.folderMode || "existing"
          );

          let destinationFolderId =
            user.drive_folder_id;

          let destinationFolderName =
            "My main folder";


          // =====================================
          // OPTION 1: CREATE NEW FOLDER
          // =====================================

          if (folderMode === "new") {

            const folderName = String(
              req.body.newFolderName || ""
            ).trim();

            if (
              !folderName ||
              folderName.length > 80
            ) {
              return res.status(400).json({
                error: "Folder name must be between 1 and 80 characters."
              });
            }

            // Check for duplicate folder names.
            const existingFolders =
              await listUserSubfolders(
                user.drive_folder_id
              );

            const duplicate = existingFolders.find(
              folder =>
                String(folder.name || "").toLowerCase() ===
                folderName.toLowerCase()
            );

            if (duplicate) {
              return res.status(409).json({
                error: "A folder with this name already exists. Select it from Existing folder."
              });
            }

            // Create new folder inside this user's root folder.
            const createdFolder =
              await createUserSubfolder(
                folderName,
                user.drive_folder_id
              );

            destinationFolderId = createdFolder.id;

            destinationFolderName = createdFolder.name;
          }


          // =====================================
          // OPTION 2: USE EXISTING FOLDER
          // =====================================

          else if (folderMode === "existing") {

            const requestedFolderId = String(
              req.body.folderId ||
              user.drive_folder_id
            );

            // User's root folder is also selectable.
            if (
              requestedFolderId === user.drive_folder_id
            ) {
              destinationFolderId =
                user.drive_folder_id;
            }

            else {

              // Only allow direct subfolders belonging
              // to this authenticated user's root folder.
              const existingFolders =
                await listUserSubfolders(
                  user.drive_folder_id
                );

              const allowedFolder =
                existingFolders.find(
                  folder =>
                    folder.id === requestedFolderId
                );

              if (!allowedFolder) {
                return res.status(400).json({
                  error: "Selected folder is invalid. Refresh the folder list and try again."
                });
              }

              destinationFolderId = allowedFolder.id;

              destinationFolderName = allowedFolder.name;
            }
          }

          else {
            return res.status(400).json({
              error: "Invalid folder selection."
            });
          }


          // =====================================
          // UPLOAD ACTUAL FILE TO GOOGLE DRIVE
          // =====================================

          const file = await uploadToDrive(
            req.file,
            destinationFolderId
          );

          const fileId = crypto.randomUUID();

          const createdAt = new Date().toISOString();


          // =====================================
          // SAVE FILE METADATA IN GOOGLE SHEETS
          // =====================================

          await appendRow("Files", [
            fileId,
            user.id,
            file.name,
            file.mimeType,
            String(
              Number(file.size || req.file.size)
            ),
            file.id,
            createdAt
          ]);


          // =====================================
          // SUCCESS RESPONSE
          // =====================================

          return res.status(201).json({
            ok: true,

            message: "File uploaded successfully.",

            destinationFolder: destinationFolderName,

            file: {
              id: fileId,
              name: file.name,
              size: Number(
                file.size || req.file.size
              ),
              mimeType: file.mimeType
            }
          });

        } catch (uploadError) {

          console.error(
            "Upload failed:",
            uploadError
          );

          return res.status(500).json({
            error:
              "Upload failed. " +
              uploadError.message
          });
        }
      }
    );
  }
);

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

      const drive = driveClient();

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
// GOOGLE DRIVE OAUTH
// =====================================

app.get(
  "/auth/google",
  requireAdmin,
  (_req, res) => {

    const oauth = new google.auth.OAuth2(
      process.env.GOOGLE_CLIENT_ID,
      process.env.GOOGLE_CLIENT_SECRET,
      process.env.GOOGLE_REDIRECT_URI
    );

    const url = oauth.generateAuthUrl({
      access_type: "offline",
      prompt: "consent",

      scope: [
        "https://www.googleapis.com/auth/drive"
      ]
    });

    res.redirect(url);
  }
);

app.get(
  "/auth/google/callback",
  requireAdmin,
  async (req, res) => {

    try {
      const oauth = new google.auth.OAuth2(
        process.env.GOOGLE_CLIENT_ID,
        process.env.GOOGLE_CLIENT_SECRET,
        process.env.GOOGLE_REDIRECT_URI
      );

      const { tokens } = await oauth.getToken(
        req.query.code
      );

      if (tokens.refresh_token) {
        console.log(
          "Google OAuth returned a refresh token. Configure it securely as GOOGLE_REFRESH_TOKEN; do not share it."
        );
      }

      res.send(
        "Google Drive OAuth completed. Configure any newly issued refresh token securely in Render Environment, then redeploy."
      );

    } catch (error) {

      res.status(500).send(
        "Google OAuth failed: " + error.message
      );
    }
  }
);

// =====================================
// GLOBAL ERROR HANDLER
// =====================================

app.use((error, _req, res, _next) => {

  console.error(error);

  res.status(500).json({
    error: "Unexpected server error."
  });

});

// =====================================
// START SERVER
// =====================================

async function start() {

  try {

    // Verify Users sheet including column I.
    await sheets.spreadsheets.values.get({
      spreadsheetId: SPREADSHEET_ID,
      range: "Users!A1:I1"
    });

    // Verify Files sheet.
    await sheets.spreadsheets.values.get({
      spreadsheetId: SPREADSHEET_ID,
      range: "Files!A1:G1"
    });

    await ensureInitialAdmin();

    app.listen(PORT, () => {

      console.log(
        `FileHub running at http://localhost:${PORT} (Google Sheets database)`
      );

    });

  } catch (error) {

    console.error(
      "FileHub startup failed. Check Google Sheets tabs, sharing, service-account secret file and environment variables.",
      error
    );

    process.exit(1);
  }
}

start();
