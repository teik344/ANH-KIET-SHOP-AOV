const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = 3000;

// CẤU HÌNH SHOP & NGÂN HÀNG NHẬN TIỀN (Thay bằng thông tin của bạn)
const ADMIN_PASS = 'admin123'; // Đổi mật khẩu admin trước khi chạy thật
const BANK_CONFIG = {
  bankId: 'MB',          // Mã ngân hàng (MB, VCB, ACB, TCB, BIDV...)
  accountNo: '0123456789',
  accountName: 'NGUYEN VAN A'
};

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Khởi tạo SQLite Database
const db = new sqlite3.Database('./shop.db');
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    price INTEGER NOT NULL,
    description TEXT,
    credentials TEXT NOT NULL, -- Tài khoản|Mật khẩu (BẢO MẬT)
    status TEXT DEFAULT 'available' -- available | reserved | sold
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_code TEXT UNIQUE NOT NULL,
    account_id INTEGER NOT NULL,
    contact TEXT NOT NULL,
    amount INTEGER NOT NULL,
    status TEXT DEFAULT 'pending', -- pending | paid | cancelled
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(account_id) REFERENCES accounts(id)
  )`);
});

// --- API CÔNG KHAI (KHÁCH HÀNG) ---

// 1. Lấy danh sách acc đang bán (TUYỆT ĐỐI KHÔNG TRẢ VỀ cột credentials)
app.get('/api/accounts', (req, res) => {
  db.all(
    `SELECT id, title, category, price, description FROM accounts WHERE status = 'available' ORDER BY id DESC`,
    [],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows);
    }
  );
});

// 2. Tạo đơn hàng & sinh mã QR VietQR
app.post('/api/orders', (req, res) => {
  const { account_id, contact } = req.body;
  if (!account_id || !contact) return res.status(400).json({ error: 'Thiếu thông tin' });

  db.get(`SELECT * FROM accounts WHERE id = ? AND status = 'available'`, [account_id], (err, acc) => {
    if (err || !acc) return res.status(404).json({ error: 'Acc này đã được mua hoặc đang giữ chỗ!' });

    const orderCode = 'ACC' + Math.floor(100000 + Math.random() * 900000);
    db.run(`UPDATE accounts SET status = 'reserved' WHERE id = ?`, [account_id]);
    db.run(
      `INSERT INTO orders (order_code, account_id, contact, amount) VALUES (?, ?, ?, ?)`,
      [orderCode, acc.id, contact, acc.price],
      function (err) {
        if (err) return res.status(500).json({ error: err.message });
        const qrUrl = `https://img.vietqr.io/image/${BANK_CONFIG.bankId}-${BANK_CONFIG.accountNo}-compact2.png?amount=${acc.price}&addInfo=${orderCode}&accountName=${encodeURIComponent(BANK_CONFIG.accountName)}`;
        res.json({ order_code: orderCode, amount: acc.price, qr_url: qrUrl, title: acc.title });
      }
    );
  });
});

// 3. Tra cứu đơn hàng (chỉ hiện credentials khi đã paid)
app.get('/api/orders/:code', (req, res) => {
  const code = req.params.code.trim().toUpperCase();
  db.get(
    `SELECT o.order_code, o.amount, o.status, o.contact, a.title, a.credentials
     FROM orders o JOIN accounts a ON o.account_id = a.id
     WHERE o.order_code = ?`,
    [code],
    (err, row) => {
      if (err || !row) return res.status(404).json({ error: 'Không tìm thấy đơn hàng' });
      res.json({
        order_code: row.order_code,
        title: row.title,
        amount: row.amount,
        status: row.status,
        credentials: row.status === 'paid' ? row.credentials : null
      });
    }
  );
});

// --- API ADMIN ---
function checkAdmin(req, res, next) {
  if (req.headers['x-admin-pass'] !== ADMIN_PASS) {
    return res.status(401).json({ error: 'Sai mật khẩu Admin!' });
  }
  next();
}

app.get('/api/admin/data', checkAdmin, (req, res) => {
  db.all(`SELECT * FROM accounts ORDER BY id DESC`, [], (err, accounts) => {
    db.all(
      `SELECT o.*, a.title FROM orders o JOIN accounts a ON o.account_id = a.id ORDER BY o.id DESC`,
      [],
      (err2, orders) => {
        res.json({ accounts: accounts || [], orders: orders || [] });
      }
    );
  });
});

app.post('/api/admin/accounts', checkAdmin, (req, res) => {
  const { title, category, price, description, credentials } = req.body;
  db.run(
    `INSERT INTO accounts (title, category, price, description, credentials) VALUES (?, ?, ?, ?, ?)`,
    [title, category, Number(price), description, credentials],
    function (err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true, id: this.lastID });
    }
  );
});

// Duyệt đơn (hoặc hủy để mở lại acc)
app.post('/api/admin/orders/:id/:action', checkAdmin, (req, res) => {
  const { id, action } = req.params;
  db.get(`SELECT * FROM orders WHERE id = ?`, [id], (err, order) => {
    if (!order) return res.status(404).json({ error: 'Không thấy đơn' });
    if (action === 'approve') {
      db.run(`UPDATE orders SET status = 'paid' WHERE id = ?`, [id]);
      db.run(`UPDATE accounts SET status = 'sold' WHERE id = ?`, [order.account_id]);
    } else if (action === 'cancel') {
      db.run(`UPDATE orders SET status = 'cancelled' WHERE id = ?`, [id]);
      db.run(`UPDATE accounts SET status = 'available' WHERE id = ?`, [order.account_id]);
    }
    res.json({ success: true });
  });
});

// --- WEBHOOK TỰ ĐỘNG DUYỆT KHI CÓ TIỀN VÀO (SePay / Casso) ---
app.post('/api/webhook/bank', (req, res) => {
  const { content, transferAmount } = req.body;
  if (!content) return res.status(400).json({ error: 'No content' });

  const match = content.toUpperCase().match(/ACC\d{6}/);
  if (!match) return res.json({ message: 'Không khớp mã đơn' });

  const orderCode = match[0];
  db.get(`SELECT * FROM orders WHERE order_code = ? AND status = 'pending'`, [orderCode], (err, order) => {
    if (order && Number(transferAmount) >= order.amount) {
      db.run(`UPDATE orders SET status = 'paid' WHERE id = ?`, [order.id]);
      db.run(`UPDATE accounts SET status = 'sold' WHERE id = ?`, [order.account_id]);
      return res.json({ success: true, message: 'Đã tự động duyệt ' + orderCode });
    }
    res.json({ message: 'Đơn không hợp lệ hoặc sai số tiền' });
  });
});

app.listen(PORT, () => console.log(`Shop đang chạy tại http://localhost:${PORT}`));