require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const { google } = require("googleapis");
const crypto = require("crypto");

const app = express();

app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");

fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, "filehub.sqlite"));

db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 active INTEGER NOT NULL DEFAULT 1,
 drive_folder_id TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS files (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 name TEXT NOT NULL,
 mime_type TEXT,
 size INTEGER NOT NULL,
 drive_file_id TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

// =====================================
// INITIAL ADMIN ACCOUNT
// =====================================

const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || "";

if (adminEmail && adminPassword) {
  const existing = db.prepare(
    "SELECT id FROM users WHERE email = ?"
  ).get(adminEmail);

  if (!existing) {
    db.prepare(
      "INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)"
    ).run(
      process.env.ADMIN_NAME || "Admin",
      adminEmail,
      bcrypt.hashSync(adminPassword, 12),
      "admin"
    );

    console.log("Initial admin account created:", adminEmail);
  }
}

// =====================================
// MIDDLEWARE
// =====================================

app.use(helmet({ contentSecurityPolicy: false }));

app.use(express.json({ limit: "1mb" }));

app.use(express.urlencoded({ extended: false }));

app.use(session({
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: DATA_DIR
  }),

  secret: process.env.SESSION_SECRET ||
    "development-only-change-this-secret",

  resave: false,
  saveUninitialized: false,

  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

app.use(express.static(path.join(__dirname, "public")));

// =====================================
// RATE LIMITING AND UPLOAD
// =====================================

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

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

    const allowed = /^(video\/|image\/|application\/pdf|application\/msword|application\/vnd\.openxmlformats-officedocument\.|text\/plain)/i
      .test(file.mimetype);

    cb(
      allowed ? null : new Error("This file type is not allowed."),
      allowed
    );
  }
});

// =====================================
// AUTHENTICATION MIDDLEWARE
// =====================================

function requireAuth(req, res, next) {

  if (!req.session.user) {
    return res.status(401).json({
      error: "Please log in."
    });
  }

  next();
}

function requireAdmin(req, res, next) {

  if (!req.session.user || req.session.user.role !== "admin") {
    return res.status(403).json({
      error: "Admin access required."
    });
  }

  next();
}

// =====================================
// SAFE USER RESPONSE
// =====================================

function safeUser(row) {

  return {
    id: row.id,
    name: row.name,
    email: row.email,
    role: row.role,
    active: !!row.active,
    createdAt: row.created_at
  };
}

// =====================================
// GOOGLE DRIVE CLIENT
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
      "Google Drive is not configured. Add OAuth credentials and refresh token to .env."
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
// CREATE GOOGLE DRIVE FOLDER
// Folder name = User's Full Name
// =====================================

async function createDriveFolder(name) {

  const drive = driveClient();

  const safeFolderName = String(name || "")
    .trim()
    .replace(/[\\/]/g, "_");

  if (!safeFolderName) {
    throw new Error(
      "A valid user name is required to create the Drive folder."
    );
  }

  const metadata = {
    name: safeFolderName,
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
// UPLOAD FILE TO GOOGLE DRIVE
// =====================================

async function uploadToDrive(file, folderId) {

  const drive = driveClient();

  const { Readable } = require("stream");

  const result = await drive.files.create({

    requestBody: {
      name: path.basename(file.originalname)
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
// HEALTH CHECK
// =====================================

app.get("/api/health", (_req, res) => {

  res.json({
    ok: true,

    driveConfigured: !!(
      process.env.GOOGLE_CLIENT_ID &&
      process.env.GOOGLE_REFRESH_TOKEN
    )
  });

});

// =====================================
// LOGIN
// =====================================

app.post("/api/auth/login", loginLimiter, (req, res) => {

  const email = String(req.body.email || "")
    .trim()
    .toLowerCase();

  const password = String(req.body.password || "");

  const user = db.prepare(
    "SELECT * FROM users WHERE email = ?"
  ).get(email);

  if (
    !user ||
    !user.active ||
    !bcrypt.compareSync(password, user.password_hash)
  ) {
    return res.status(401).json({
      error: "Invalid email or password, or account disabled."
    });
  }

  req.session.regenerate(err => {

    if (err) {
      return res.status(500).json({
        error: "Could not start session."
      });
    }

    req.session.user = safeUser(user);

    res.json({
      user: req.session.user
    });

  });

});

// =====================================
// LOGOUT
// =====================================

app.post("/api/auth/logout", (req, res) => {

  req.session.destroy(() => {
    res.json({ ok: true });
  });

});

// =====================================
// CURRENT USER
// =====================================

app.get("/api/auth/me", (req, res) => {

  res.json({
    user: req.session.user || null
  });

});

// =====================================
// ADMIN - GET ALL USERS
// =====================================

app.get("/api/admin/users", requireAdmin, (_req, res) => {

  const rows = db.prepare(
    "SELECT id,name,email,role,active,created_at FROM users WHERE role='user' ORDER BY created_at DESC"
  ).all();

  res.json({
    users: rows.map(safeUser)
  });

});

// =====================================
// ADMIN - CREATE USER
// DRIVE FOLDER USES USER NAME
// =====================================

app.post("/api/admin/users", requireAdmin, async (req, res) => {

  const name = String(req.body.name || "").trim();

  const email = String(req.body.email || "")
    .trim()
    .toLowerCase();

  const password = String(req.body.password || "");

  // Validate name and email
  if (
    !name ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {
    return res.status(400).json({
      error: "Enter a valid name and email."
    });
  }

  // Minimum password length
  if (password.length < 10) {
    return res.status(400).json({
      error: "Temporary password must be at least 10 characters."
    });
  }

  // Bcrypt byte limit
  if (Buffer.byteLength(password, "utf8") > 72) {
    return res.status(400).json({
      error: "Password is too long for the current bcrypt configuration (maximum 72 UTF-8 bytes)."
    });
  }

  // Check existing email
  if (
    db.prepare("SELECT id FROM users WHERE email=?").get(email)
  ) {
    return res.status(409).json({
      error: "This email already has an account."
    });
  }

  try {

    // IMPORTANT:
    // Google Drive folder name will be the user's FULL NAME.
    // Previously this was createDriveFolder(email).
    const folderId = await createDriveFolder(name);

    // Save user to SQLite
    const info = db.prepare(`
      INSERT INTO users
      (name,email,password_hash,role,drive_folder_id)
      VALUES (?,?,?,?,?)
    `).run(
      name,
      email,
      bcrypt.hashSync(password, 12),
      "user",
      folderId
    );

    const createdUser = db.prepare(`
      SELECT id,name,email,role,active,created_at
      FROM users
      WHERE id=?
    `).get(info.lastInsertRowid);

    res.status(201).json({

      user: safeUser(createdUser),

      message:
        "User created and Google Drive folder created using the user's name."

    });

  } catch (error) {

    console.error("User creation / Drive folder error:", error);

    res.status(500).json({
      error:
        "Could not create user or Drive folder. Check Google Drive setup. " +
        error.message
    });

  }

});

// =====================================
// ADMIN - ENABLE / DISABLE USER
// =====================================

app.patch("/api/admin/users/:id/status", requireAdmin, (req, res) => {

  const active = req.body.active ? 1 : 0;

  const result = db.prepare(
    "UPDATE users SET active=? WHERE id=? AND role='user'"
  ).run(
    active,
    Number(req.params.id)
  );

  if (!result.changes) {
    return res.status(404).json({
      error: "User not found."
    });
  }

  res.json({ ok: true });

});

// =====================================
// ADMIN - DELETE USER
// =====================================

app.delete("/api/admin/users/:id", requireAdmin, (req, res) => {

  const id = Number(req.params.id);

  db.prepare(
    "DELETE FROM files WHERE user_id=?"
  ).run(id);

  const result = db.prepare(
    "DELETE FROM users WHERE id=? AND role='user'"
  ).run(id);

  if (!result.changes) {
    return res.status(404).json({
      error: "User not found."
    });
  }

  res.json({ ok: true });

});

// =====================================
// USER - GET FILES
// =====================================

app.get("/api/files", requireAuth, (req, res) => {

  const rows = db.prepare(
    "SELECT id,name,mime_type,size,created_at FROM files WHERE user_id=? ORDER BY created_at DESC"
  ).all(req.session.user.id);

  res.json({
    files: rows
  });

});

// =====================================
// USER - UPLOAD FILE
// =====================================

app.post("/api/files/upload", requireAuth, (req, res) => {

  upload.single("file")(req, res, async err => {

    if (err) {
      return res.status(400).json({
        error: err.message
      });
    }

    if (!req.file) {
      return res.status(400).json({
        error: "Choose a file first."
      });
    }

    try {

      const user = db.prepare(
        "SELECT drive_folder_id FROM users WHERE id=? AND active=1"
      ).get(req.session.user.id);

      if (!user || !user.drive_folder_id) {
        return res.status(500).json({
          error: "Your Drive folder is not configured. Ask admin."
        });
      }

      const file = await uploadToDrive(
        req.file,
        user.drive_folder_id
      );

      db.prepare(`
        INSERT INTO files
        (user_id,name,mime_type,size,drive_file_id)
        VALUES (?,?,?,?,?)
      `).run(
        req.session.user.id,
        file.name,
        file.mimeType,
        Number(file.size || req.file.size),
        file.id
      );

      res.status(201).json({

        ok: true,

        file: {
          name: file.name,
          size: Number(file.size || req.file.size),
          mimeType: file.mimeType
        }

      });

    } catch (error) {

      console.error(error);

      res.status(500).json({
        error: "Upload failed. " + error.message
      });

    }

  });

});

// =====================================
// USER - DOWNLOAD FILE
// =====================================

app.get("/api/files/:id/download", requireAuth, async (req, res) => {

  const row = db.prepare(
    "SELECT * FROM files WHERE id=? AND user_id=?"
  ).get(
    Number(req.params.id),
    req.session.user.id
  );

  if (!row) {
    return res.status(404).json({
      error: "File not found."
    });
  }

  try {

    const drive = driveClient();

    const response = await drive.files.get(
      {
        fileId: row.drive_file_id,
        alt: "media"
      },
      {
        responseType: "stream"
      }
    );

    res.setHeader(
      "Content-Disposition",
      `attachment; filename*=UTF-8''${encodeURIComponent(row.name)}`
    );

    res.setHeader(
      "Content-Type",
      row.mime_type || "application/octet-stream"
    );

    response.data.pipe(res);

  } catch (error) {

    console.error(error);

    res.status(500).json({
      error: "Could not download file from Drive."
    });

  }

});

// =====================================
// GOOGLE OAUTH
// =====================================

app.get("/auth/google", requireAdmin, (_req, res) => {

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

});

// =====================================
// GOOGLE OAUTH CALLBACK
// =====================================

app.get("/auth/google/callback", requireAdmin, async (req, res) => {

  try {

    const oauth = new google.auth.OAuth2(
      process.env.GOOGLE_CLIENT_ID,
      process.env.GOOGLE_CLIENT_SECRET,
      process.env.GOOGLE_REDIRECT_URI
    );

    const { tokens } = await oauth.getToken(req.query.code);

    console.log(
      "Add this refresh token to .env (keep it secret):",
      tokens.refresh_token
    );

    res.send(
      "Google Drive connected. Copy the refresh token from your server terminal into .env as GOOGLE_REFRESH_TOKEN, then restart the server. You can close this tab."
    );

  } catch (error) {

    res.status(500).send(
      "Google OAuth failed: " + error.message
    );

  }

});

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

app.listen(PORT, () => {

  console.log(
    `FileHub running at http://localhost:${PORT}`
  );

});