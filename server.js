

const fs = require('fs');
const path = require('path');
const express = require('express');
const initSqlJs = require('sql.js');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, 'shop.db');

// CẤU HÌNH SHOP & NGÂN HÀNG NHẬN TIỀN (Thay bằng thông tin của bạn)
const ADMIN_PASS = 'Vkak1903@'; // Đổi mật khẩu admin trước khi chạy thật
const BANK_CONFIG = {
  bankId: 'MB',
  accountNo: '39999999991903',
  accountName: 'VO KHANG ANH KIET'
};

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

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

async function initDb() {
  const SQL = await initSqlJs();
  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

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
      contact TEXT NOT NULL,
      amount INTEGER NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(account_id) REFERENCES accounts(id)
    )
  `);

  saveDb();
}

// --- API CÔNG KHAI (KHÁCH HÀNG) ---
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
    const { account_id, contact } = req.body || {};
    if (!account_id || !contact) {
      return res.status(400).json({ error: 'Thiếu thông tin' });
    }

    const acc = queryOne(
      `SELECT * FROM accounts WHERE id = ? AND status = 'available'`,
      [account_id]
    );
    if (!acc) {
      return res.status(404).json({ error: 'Acc này đã được mua hoặc đang giữ chỗ!' });
    }

    const orderCode = 'ACC' + Math.floor(100000 + Math.random() * 900000);
    runSql(`UPDATE accounts SET status = 'reserved' WHERE id = ?`, [account_id], false);
    runSql(
      `INSERT INTO orders (order_code, account_id, contact, amount) VALUES (?, ?, ?, ?)`,
      [orderCode, acc.id, contact, acc.price],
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
    if (!row) {
      return res.status(404).json({ error: 'Không tìm thấy đơn hàng' });
    }
    res.json({
      order_code: row.order_code,
      title: row.title,
      amount: row.amount,
      status: row.status,
      credentials: row.status === 'paid' ? row.credentials : null
    });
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
      `SELECT o.*, a.title FROM orders o JOIN accounts a ON o.account_id = a.id ORDER BY o.id DESC`
    );
    res.json({ accounts, orders });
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
    if (!order) {
      return res.status(404).json({ error: 'Không thấy đơn' });
    }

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

// --- WEBHOOK TỰ ĐỘNG DUYỆT KHI CÓ TIỀN VÀO (SePay / Casso) ---
app.post('/api/webhook/bank', (req, res) => {
  try {
    const { content, transferAmount } = req.body || {};
    if (!content) return res.status(400).json({ error: 'No content' });

    const match = String(content).toUpperCase().match(/ACC\d{6}/);
    if (!match) return res.json({ message: 'Không khớp mã đơn' });

    const orderCode = match[0];
    const order = queryOne(
      `SELECT * FROM orders WHERE order_code = ? AND status = 'pending'`,
      [orderCode]
    );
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
