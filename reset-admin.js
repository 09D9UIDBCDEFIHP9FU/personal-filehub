require("dotenv").config();

const fs = require("fs");
const path = require("path");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");

const dbPath = path.join(__dirname, "data", "filehub.sqlite");

if (!fs.existsSync(dbPath)) {
  console.error("Database file not found!");
  process.exit(1);
}

const name = process.env.ADMIN_NAME || "Portal Admin";
const email = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const password = process.env.ADMIN_PASSWORD || "";

if (!email || !password) {
  console.error("ADMIN_EMAIL or ADMIN_PASSWORD missing in .env");
  process.exit(1);
}

const backupPath = dbPath + ".backup";
fs.copyFileSync(dbPath, backupPath);

const db = new Database(dbPath);

try {
  const hash = bcrypt.hashSync(password, 12);

  const user = db
    .prepare("SELECT id FROM users WHERE email = ?")
    .get(email);

  if (user) {
    db.prepare(`
      UPDATE users
      SET name = ?, password_hash = ?, role = 'admin', active = 1
      WHERE id = ?
    `).run(name, hash, user.id);

    console.log("Existing account updated as Admin.");
  } else {
    db.prepare(`
      INSERT INTO users (name, email, password_hash, role, active)
      VALUES (?, ?, ?, 'admin', 1)
    `).run(name, email, hash);

    console.log("New Admin account created.");
  }

  console.log("Admin setup successful:", email);
} finally {
  db.close();
}