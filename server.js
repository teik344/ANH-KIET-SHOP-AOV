
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const initSqlJs = require('sql.js');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, 'shop.db');

const ADMIN_PASS = process.env.ADMIN_PASS || 'Vkak1903@';
const AUTH_SECRET =
  process.env.AUTH_SECRET ||
  crypto.createHash('sha256').update(ADMIN_PASS + ':aov-secret').digest('hex');

const BANK_CONFIG = {
  bankId: 'MB',
  accountNo: '39999999991903',
  accountName: 'VO KHANG ANH KIET',
};

app.use(express.json());
app.use(express.static(__dirname));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

let db;

function saveDb() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

function queryAll(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

function queryOne(sql, params = []) {
  const rows = queryAll(sql, params);
  return rows[0] || null;
}

function runSql(sql, params = [], shouldSave = true) {
  db.run(sql, params);
  const row = queryOne('SELECT last_insert_rowid() AS id');
  if (shouldSave) saveDb();
  return { lastID: row ? row.id : null };
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, key] = parts;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function getCustomerFromReq(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  return verifyToken(auth.slice(7).trim());
}

function normalizeThreadKey(raw) {
  return String(raw || 'ZALO_0369331428')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, '_')
    .slice(0, 64) || 'ZALO_0369331428';
}

async function initDb() {
  const SQL = await initSqlJs();
  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS customers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      contact TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      price INTEGER NOT NULL,
      description TEXT,
      credentials TEXT NOT NULL,
      status TEXT DEFAULT 'available'
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_code TEXT UNIQUE NOT NULL,
      account_id INTEGER NOT NULL,
      customer_id INTEGER,
      contact TEXT NOT NULL,
      amount INTEGER NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(account_id) REFERENCES accounts(id),
      FOREIGN KEY(customer_id) REFERENCES customers(id)
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS support_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      thread_key TEXT NOT NULL,
      sender TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  const cols = queryAll(`PRAGMA table_info(orders)`);
  if (!cols.some((c) => c.name === 'customer_id')) {
    db.run(`ALTER TABLE orders ADD COLUMN customer_id INTEGER`);
  }

  saveDb();
}

// --- AUTH KHÁCH HÀNG ---
app.post('/api/auth/register', (req, res) => {
  try {
    const { name, contact, password } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanContact = String(contact || '').trim().toLowerCase();
    const rawPass = String(password || '');

    if (!cleanName || !cleanContact || rawPass.length < 6) {
      return res.status(400).json({ error: 'Nhập đủ tên, SĐT/Email và mật khẩu (>= 6 ký tự)' });
    }
    const exists = queryOne(`SELECT id FROM customers WHERE contact = ?`, [cleanContact]);
    if (exists) {
      return res.status(409).json({ error: 'SĐT/Email này đã được đăng ký' });
    }

    const passwordHash = hashPassword(rawPass);
    const result = runSql(
      `INSERT INTO customers (name, contact, password_hash) VALUES (?, ?, ?)`,
      [cleanName, cleanContact, passwordHash],
      true
    );
    const token = signToken({
      id: result.lastID,
      name: cleanName,
      contact: cleanContact,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    });
    res.json({ success: true, token, customer: { id: result.lastID, name: cleanName, contact: cleanContact } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { contact, password } = req.body || {};
    const cleanContact = String(contact || '').trim().toLowerCase();
    const customer = queryOne(`SELECT * FROM customers WHERE contact = ?`, [cleanContact]);
    if (!customer || !verifyPassword(password, customer.password_hash)) {
      return res.status(401).json({ error: 'Sai thông tin đăng nhập hoặc mật khẩu' });
    }
    const token = signToken({
      id: customer.id,
      name: customer.name,
      contact: customer.contact,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    });
    res.json({ success: true, token, customer: { id: customer.id, name: customer.name, contact: customer.contact } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', (req, res) => {
  const customer = getCustomerFromReq(req);
  if (!customer) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const orders = queryAll(
    `SELECT o.order_code, o.amount, o.status, o.created_at, a.title
     FROM orders o JOIN accounts a ON o.account_id = a.id
     WHERE o.customer_id = ? ORDER BY o.id DESC`,
    [customer.id]
  );
  res.json({ customer: { id: customer.id, name: customer.name, contact: customer.contact }, orders });
});

// --- API KHÁCH HÀNG ---
app.get('/api/accounts', (req, res) => {
  try {
    const rows = queryAll(
      `SELECT id, title, category, price, description FROM accounts WHERE status = 'available' ORDER BY id DESC`
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/orders', (req, res) => {
  try {
    const customer = getCustomerFromReq(req);
    const { account_id, contact } = req.body || {};
    const finalContact = String(contact || customer?.contact || '').trim();
    if (!account_id || !finalContact) {
      return res.status(400).json({ error: 'Thiếu thông tin' });
    }
    const acc = queryOne(`SELECT * FROM accounts WHERE id = ? AND status = 'available'`, [account_id]);
    if (!acc) {
      return res.status(404).json({ error: 'Acc này đã được mua hoặc đang giữ chỗ!' });
    }
    const orderCode = 'ACC' + Math.floor(100000 + Math.random() * 900000);
    runSql(`UPDATE accounts SET status = 'reserved' WHERE id = ?`, [account_id], false);
    runSql(
      `INSERT INTO orders (order_code, account_id, customer_id, contact, amount) VALUES (?, ?, ?, ?, ?)`,
      [orderCode, acc.id, customer ? customer.id : null, finalContact, acc.price],
      true
    );
    const qrUrl = `https://img.vietqr.io/image/${BANK_CONFIG.bankId}-${BANK_CONFIG.accountNo}-compact2.png?amount=${acc.price}&addInfo=${orderCode}&accountName=${encodeURIComponent(BANK_CONFIG.accountName)}`;
    res.json({ order_code: orderCode, amount: acc.price, qr_url: qrUrl, title: acc.title });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/orders/:code', (req, res) => {
  try {
    const code = String(req.params.code || '').trim().toUpperCase();
    const row = queryOne(
      `SELECT o.order_code, o.amount, o.status, o.contact, a.title, a.credentials
       FROM orders o JOIN accounts a ON o.account_id = a.id
       WHERE o.order_code = ?`,
      [code]
    );
    if (!row) return res.status(404).json({ error: 'Không tìm thấy đơn hàng' });
    res.json({
      order_code: row.order_code,
      title: row.title,
      amount: row.amount,
      status: row.status,
      credentials: row.status === 'paid' ? row.credentials : null,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- CSKH CHAT ---
app.get('/api/support/messages', (req, res) => {
  try {
    const threadKey = normalizeThreadKey(req.query.thread);
    const rows = queryAll(
      `SELECT id, thread_key, sender, message, created_at
       FROM support_messages WHERE thread_key = ? ORDER BY id ASC LIMIT 100`,
      [threadKey]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/support/messages', (req, res) => {
  try {
    const { thread_key, message } = req.body || {};
    const key = normalizeThreadKey(thread_key);
    const text = String(message || '').trim().slice(0, 1000);
    if (!text) return res.status(400).json({ error: 'Nhập nội dung tin nhắn' });
    const result = runSql(
      `INSERT INTO support_messages (thread_key, sender, message) VALUES (?, 'customer', ?)`,
      [key, text],
      true
    );
    res.json({ success: true, id: result.lastID, thread_key: key });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API ADMIN ---
function checkAdmin(req, res, next) {
  if (req.headers['x-admin-pass'] !== ADMIN_PASS) {
    return res.status(401).json({ error: 'Sai mật khẩu Admin!' });
  }
  next();
}

app.get('/api/admin/data', checkAdmin, (req, res) => {
  try {
    const accounts = queryAll(`SELECT * FROM accounts ORDER BY id DESC`);
    const orders = queryAll(
      `SELECT o.*, a.title, c.name AS customer_name
       FROM orders o
       JOIN accounts a ON o.account_id = a.id
       LEFT JOIN customers c ON o.customer_id = c.id
       ORDER BY o.id DESC`
    );
    const customers = queryAll(`SELECT id, name, contact, created_at FROM customers ORDER BY id DESC`);
    const threads = queryAll(
      `SELECT thread_key, MAX(id) AS last_id, MAX(created_at) AS last_time
       FROM support_messages GROUP BY thread_key ORDER BY last_id DESC LIMIT 50`
    );
    res.json({ accounts, orders, customers, threads });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/support/messages', checkAdmin, (req, res) => {
  try {
    const key = normalizeThreadKey(req.query.thread);
    const rows = queryAll(
      `SELECT id, thread_key, sender, message, created_at
       FROM support_messages WHERE thread_key = ? ORDER BY id ASC LIMIT 200`,
      [key]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/support/reply', checkAdmin, (req, res) => {
  try {
    const { thread_key, message } = req.body || {};
    const key = normalizeThreadKey(thread_key);
    const text = String(message || '').trim().slice(0, 1000);
    if (!text) return res.status(400).json({ error: 'Thiếu nội dung trả lời' });
    const result = runSql(
      `INSERT INTO support_messages (thread_key, sender, message) VALUES (?, 'admin', ?)`,
      [key, text],
      true
    );
    res.json({ success: true, id: result.lastID });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/accounts', checkAdmin, (req, res) => {
  try {
    const { title, category, price, description, credentials } = req.body || {};
    const result = runSql(
      `INSERT INTO accounts (title, category, price, description, credentials) VALUES (?, ?, ?, ?, ?)`,
      [title, category, Number(price), description, credentials],
      true
    );
    res.json({ success: true, id: result.lastID });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/orders/:id/:action', checkAdmin, (req, res) => {
  try {
    const { id, action } = req.params;
    const order = queryOne(`SELECT * FROM orders WHERE id = ?`, [id]);
    if (!order) return res.status(404).json({ error: 'Không thấy đơn' });
    if (action === 'approve') {
      runSql(`UPDATE orders SET status = 'paid' WHERE id = ?`, [id], false);
      runSql(`UPDATE accounts SET status = 'sold' WHERE id = ?`, [order.account_id], true);
    } else if (action === 'cancel') {
      runSql(`UPDATE orders SET status = 'cancelled' WHERE id = ?`, [id], false);
      runSql(`UPDATE accounts SET status = 'available' WHERE id = ?`, [order.account_id], true);
    }
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/webhook/bank', (req, res) => {
  try {
    const { content, transferAmount } = req.body || {};
    if (!content) return res.status(400).json({ error: 'No content' });
    const match = String(content).toUpperCase().match(/ACC\d{6}/);
    if (!match) return res.json({ message: 'Không khớp mã đơn' });
    const orderCode = match[0];
    const order = queryOne(`SELECT * FROM orders WHERE order_code = ? AND status = 'pending'`, [orderCode]);
    if (order && Number(transferAmount) >= order.amount) {
      runSql(`UPDATE orders SET status = 'paid' WHERE id = ?`, [order.id], false);
      runSql(`UPDATE accounts SET status = 'sold' WHERE id = ?`, [order.account_id], true);
      return res.json({ success: true, message: 'Đã tự động duyệt ' + orderCode });
    }
    res.json({ message: 'Đơn không hợp lệ hoặc sai số tiền' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

initDb()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Shop đang chạy tại cổng ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Lỗi khởi tạo database:', err);
    process.exit(1);
  });
