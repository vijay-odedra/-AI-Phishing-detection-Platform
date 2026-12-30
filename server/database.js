const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcryptjs');

const dbPath = path.resolve(__dirname, 'phishing_platform.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Error opening database', err.message);
  } else {
    console.log('Connected to SQLite database.');
    initDb();
  }
});

function initDb() {
  db.serialize(() => {
    // Users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT DEFAULT 'user',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`, () => {
      // Create default admin if not exists
      db.get(`SELECT * FROM users WHERE email = ?`, ['admin@phishguard.com'], async (err, row) => {
        if (!row) {
          const hashedPassword = await bcrypt.hash('admin123', 10);
          db.run(`INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)`,
            ['Admin User', 'admin@phishguard.com', hashedPassword, 'admin']);
          console.log('Default admin created: admin@phishguard.com / admin123');
        }
      });

      // Create default test user if not exists
      db.get(`SELECT * FROM users WHERE email = ?`, ['user@phishguard.com'], async (err, row) => {
        if (!row) {
          const hashedPassword = await bcrypt.hash('user123', 10);
          db.run(`INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)`,
            ['Demo User', 'user@phishguard.com', hashedPassword, 'user']);
          console.log('Default user created: user@phishguard.com / user123');
        }
      });
    });

    // Scans table (URL & Email scans)
    db.run(`CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      scan_type TEXT NOT NULL, -- 'url' or 'email'
      input_data TEXT NOT NULL,
      risk_level TEXT NOT NULL, -- 'LOW', 'MEDIUM', 'HIGH'
      status TEXT NOT NULL,
      recommendation TEXT NOT NULL,
      details TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    // Keywords table for Admin Management
    db.run(`CREATE TABLE IF NOT EXISTS keywords (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      keyword TEXT UNIQUE NOT NULL,
      risk_score INTEGER DEFAULT 25,
      category TEXT DEFAULT 'general',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`, () => {
      db.get(`SELECT COUNT(*) as count FROM keywords`, (err, row) => {
        if (row && row.count === 0) {
          const defaultKeywords = [
            ['suspend', 30, 'urgency'],
            ['verify', 25, 'action'],
            ['bank', 20, 'financial'],
            ['urgent', 30, 'urgency'],
            ['password', 35, 'credential'],
            ['login', 25, 'credential'],
            ['free', 15, 'scam'],
            ['winner', 30, 'scam'],
            ['lottery', 30, 'scam'],
            ['click here', 25, 'action'],
            ['security alert', 35, 'urgency'],
            ['update billing', 30, 'financial'],
            ['account locked', 35, 'urgency'],
            ['gift card', 25, 'scam']
          ];
          const stmt = db.prepare(`INSERT INTO keywords (keyword, risk_score, category) VALUES (?, ?, ?)`);
          defaultKeywords.forEach(kw => stmt.run(kw));
          stmt.finalize();
          console.log('Default phishing keywords seeded.');
        }
      });
    });
  });
}

module.exports = db;
