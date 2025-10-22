const path = require('path');
const fs = require('fs');
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const morgan = require('morgan');

// Ensure data directory exists
const DATA_DIR = path.join(__dirname, '../data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const DB_PATH = path.join(DATA_DIR, 'app.sqlite3');
const db = new sqlite3.Database(DB_PATH);

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    fullname TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS password_resets (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

// Promisified helpers
function dbGet(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
  });
}

function dbAll(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows)));
  });
}

function dbRun(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) return reject(err);
      resolve(this);
    });
  });
}

const app = express();
const PORT = process.env.PORT || 3000;

app.use(morgan('dev'));
app.use(express.json());
app.use(
  session({
    store: new SQLiteStore({ dir: DATA_DIR, db: 'sessions.sqlite3' }),
    secret: process.env.SESSION_SECRET || 'dev-secret-change-me',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      maxAge: 1000 * 60 * 60 * 24 * 7, // 7 days
    },
  })
);

const FRONTEND_DIR = path.join(__dirname, '../proje');
app.use(express.static(FRONTEND_DIR));

app.get('/', (req, res) => {
  res.redirect('/login.html');
});

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ ok: false, error: 'Oturum bulunamadı' });
  }
  next();
}

function publicUser(row) {
  if (!row) return null;
  return { id: row.id, fullname: row.fullname, email: row.email, createdAt: row.created_at };
}

// Auth routes
app.post('/api/auth/register', async (req, res) => {
  try {
    const { fullname, email, password } = req.body || {};
    if (!fullname || !email || !password) {
      return res.status(400).json({ ok: false, error: 'Zorunlu alanlar eksik' });
    }
    const normalizedEmail = String(email).trim().toLowerCase();

    const existing = await dbGet('SELECT id FROM users WHERE email = ?', [normalizedEmail]);
    if (existing) {
      return res.status(409).json({ ok: false, error: 'Bu e-posta zaten kayıtlı' });
    }

    const userId = uuidv4();
    const passwordHash = await bcrypt.hash(String(password), 10);

    await dbRun(
      'INSERT INTO users (id, fullname, email, password_hash) VALUES (?, ?, ?, ?)',
      [userId, fullname.trim(), normalizedEmail, passwordHash]
    );

    // Seed sample tasks for demo
    const sampleTasks = [
      { title: 'Hoş geldiniz! İlk göreviniz', description: 'Profilinizi güncelleyin', status: 'pending' },
      { title: 'Ekip tanışması', description: 'Ekip ile kısa toplantı', status: 'in_progress' },
      { title: 'Enerji tasarruf planı', description: 'Ön taslağı inceleyin', status: 'completed' },
    ];
    for (const t of sampleTasks) {
      await dbRun(
        'INSERT INTO tasks (id, user_id, title, description, status) VALUES (?, ?, ?, ?, ?)',
        [uuidv4(), userId, t.title, t.description, t.status]
      );
    }

    req.session.userId = userId;
    const user = await dbGet('SELECT * FROM users WHERE id = ?', [userId]);
    return res.status(201).json({ ok: true, user: publicUser(user) });
  } catch (err) {
    console.error('register error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ ok: false, error: 'E-posta ve şifre gerekli' });
    }
    const normalizedEmail = String(email).trim().toLowerCase();

    const user = await dbGet('SELECT * FROM users WHERE email = ?', [normalizedEmail]);
    if (!user) {
      return res.status(401).json({ ok: false, error: 'Geçersiz bilgiler' });
    }

    const match = await bcrypt.compare(String(password), user.password_hash);
    if (!match) {
      return res.status(401).json({ ok: false, error: 'Geçersiz bilgiler' });
    }

    req.session.userId = user.id;
    return res.json({ ok: true, user: publicUser(user) });
  } catch (err) {
    console.error('login error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

app.get('/api/auth/me', async (req, res) => {
  try {
    if (!req.session.userId) return res.json({ ok: false, user: null });
    const user = await dbGet('SELECT * FROM users WHERE id = ?', [req.session.userId]);
    return res.json({ ok: true, user: publicUser(user) });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.post('/api/auth/forgot', async (req, res) => {
  try {
    const { email } = req.body || {};
    const normalizedEmail = (email || '').trim().toLowerCase();
    const user = await dbGet('SELECT * FROM users WHERE email = ?', [normalizedEmail]);

    if (!user) {
      // Do not reveal user existence
      return res.json({ ok: true, message: 'Eğer kayıtlıysa e-posta gönderildi', token: null });
    }

    const token = uuidv4();
    const expiresAt = new Date(Date.now() + 1000 * 60 * 60).toISOString(); // 1h

    await dbRun('INSERT INTO password_resets (token, user_id, expires_at) VALUES (?, ?, ?)', [token, user.id, expiresAt]);

    console.log('Şifre sıfırlama tokenı:', token);
    // In real app: send email. Here we return token for demo.
    return res.json({ ok: true, message: 'Sıfırlama bağlantısı oluşturuldu', token });
  } catch (err) {
    console.error('forgot error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.post('/api/auth/reset', async (req, res) => {
  try {
    const { token, newPassword } = req.body || {};
    if (!token || !newPassword) {
      return res.status(400).json({ ok: false, error: 'Token ve yeni şifre gerekli' });
    }

    const row = await dbGet('SELECT * FROM password_resets WHERE token = ?', [token]);
    if (!row) return res.status(400).json({ ok: false, error: 'Geçersiz token' });

    if (new Date(row.expires_at).getTime() < Date.now()) {
      await dbRun('DELETE FROM password_resets WHERE token = ?', [token]);
      return res.status(400).json({ ok: false, error: 'Token süresi dolmuş' });
    }

    const hash = await bcrypt.hash(String(newPassword), 10);
    await dbRun('UPDATE users SET password_hash = ? WHERE id = ?', [hash, row.user_id]);
    await dbRun('DELETE FROM password_resets WHERE token = ?', [token]);

    return res.json({ ok: true, message: 'Şifre güncellendi' });
  } catch (err) {
    console.error('reset error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

// Tasks routes
app.get('/api/tasks', requireAuth, async (req, res) => {
  try {
    const { status } = req.query;
    let sql = 'SELECT * FROM tasks WHERE user_id = ?';
    const params = [req.session.userId];
    if (status) {
      sql += ' AND status = ?';
      params.push(status);
    }
    sql += ' ORDER BY created_at DESC';
    const rows = await dbAll(sql, params);
    return res.json({ ok: true, tasks: rows });
  } catch (err) {
    console.error('tasks list error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.get('/api/tasks/summary', requireAuth, async (req, res) => {
  try {
    const userId = req.session.userId;
    const totalRow = await dbGet('SELECT COUNT(*) as c FROM tasks WHERE user_id = ?', [userId]);
    const pendingRow = await dbGet("SELECT COUNT(*) as c FROM tasks WHERE user_id = ? AND status = 'pending'", [userId]);
    const progressRow = await dbGet("SELECT COUNT(*) as c FROM tasks WHERE user_id = ? AND status = 'in_progress'", [userId]);
    const completedRow = await dbGet("SELECT COUNT(*) as c FROM tasks WHERE user_id = ? AND status = 'completed'", [userId]);

    const total = totalRow.c || 0;
    const completed = completedRow.c || 0;
    const completionRate = total > 0 ? Math.round((completed / total) * 100) : 0;

    return res.json({
      ok: true,
      summary: {
        total: total,
        pending: pendingRow.c || 0,
        inProgress: progressRow.c || 0,
        completed: completed,
        completionRate,
      },
    });
  } catch (err) {
    console.error('tasks summary error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.post('/api/tasks', requireAuth, async (req, res) => {
  try {
    const { title, description, status } = req.body || {};
    if (!title) return res.status(400).json({ ok: false, error: 'Başlık gerekli' });
    const id = uuidv4();
    const s = ['pending', 'in_progress', 'completed'].includes(status) ? status : 'pending';
    await dbRun(
      'INSERT INTO tasks (id, user_id, title, description, status) VALUES (?, ?, ?, ?, ?)',
      [id, req.session.userId, title.trim(), description || null, s]
    );
    const task = await dbGet('SELECT * FROM tasks WHERE id = ?', [id]);
    return res.status(201).json({ ok: true, task });
  } catch (err) {
    console.error('task create error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.put('/api/tasks/:id', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { title, description, status } = req.body || {};
    const task = await dbGet('SELECT * FROM tasks WHERE id = ? AND user_id = ?', [id, req.session.userId]);
    if (!task) return res.status(404).json({ ok: false, error: 'Görev bulunamadı' });

    const newTitle = title !== undefined ? String(title).trim() : task.title;
    const newDesc = description !== undefined ? description : task.description;
    const newStatus = status && ['pending', 'in_progress', 'completed'].includes(status) ? status : task.status;

    await dbRun(
      'UPDATE tasks SET title = ?, description = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [newTitle, newDesc, newStatus, id]
    );

    const updated = await dbGet('SELECT * FROM tasks WHERE id = ?', [id]);
    return res.json({ ok: true, task: updated });
  } catch (err) {
    console.error('task update error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.delete('/api/tasks/:id', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const task = await dbGet('SELECT * FROM tasks WHERE id = ? AND user_id = ?', [id, req.session.userId]);
    if (!task) return res.status(404).json({ ok: false, error: 'Görev bulunamadı' });

    await dbRun('DELETE FROM tasks WHERE id = ?', [id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error('task delete error', err);
    return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
  }
});

app.listen(PORT, () => {
  console.log(`EcoTask backend http://localhost:${PORT}`);
});
