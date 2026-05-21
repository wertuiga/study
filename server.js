require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt  = require('bcrypt');
const path    = require('path');
const pool    = require('./db');

const app  = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: 'fitlife_secret_key_2024',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

app.use(express.static(path.join(__dirname, 'public')));

const isAdmin = (req, res, next) => {
  if (req.session.user && req.session.user.role === 'admin') return next();
  res.status(403).json({ error: 'Доступ запрещён — только для администраторов' });
};

const isAuth = (req, res, next) => {
  if (req.session.user) return next();
  res.status(401).json({ error: 'Необходима авторизация' });
};

// ─── Маршруты HTML страниц ────────────────────────────────────────────────
app.get('/',              (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('/schedule',      (req, res) => res.sendFile(path.join(__dirname, 'public', 'schedule.html')));
app.get('/login',         (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/profile',       (req, res) => res.sendFile(path.join(__dirname, 'public', 'profile.html')));
app.get('/admin',         (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('/admin/schedule',(req, res) => res.sendFile(path.join(__dirname, 'public', 'schedule.html')));

// ─── API: Авторизация ─────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { last_name, first_name, middle_name, email, password } = req.body;
  try {
    const exists = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (exists.rows.length) return res.status(400).json({ error: 'Email уже зарегистрирован' });

    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      `INSERT INTO users (last_name, first_name, middle_name, email, password_hash, role_id)
       VALUES ($1, $2, $3, $4, $5, (SELECT id FROM roles WHERE name='user'))
       RETURNING id, first_name, last_name, email`,
      [last_name, first_name, middle_name, email, hash]
    );
    const user = result.rows[0];
    req.session.user = { id: user.id, name: user.first_name, email: user.email, role: 'user' };
    res.json({ message: 'Регистрация успешна', name: user.first_name });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка регистрации' });
  }
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const result = await pool.query(
      `SELECT u.*, r.name AS role_name
       FROM users u JOIN roles r ON u.role_id = r.id
       WHERE u.email = $1`, [email]
    );
    if (!result.rows.length) return res.status(401).json({ error: 'Неверный email или пароль' });

    const user = result.rows[0];
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Неверный email или пароль' });

    req.session.user = {
      id: user.id,
      name: user.first_name,
      email: user.email,
      role: user.role_name
    };
    res.json({ message: 'Вход выполнен', name: user.first_name, role: user.role_name });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка входа' });
  }
});

app.get('/api/me', (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: 'Не авторизован' });
  res.json(req.session.user);
});

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ message: 'Выход выполнен' });
});

// ─── API: Расписание (CRUD) ───────────────────────────────────────────────
app.get('/api/schedule', async (req, res) => {
  const page   = parseInt(req.query.page)  || 1;
  const limit  = parseInt(req.query.limit) || 5;
  const search = req.query.search || '';
  const level  = req.query.level  || '';
  const offset = (page - 1) * limit;

  try {
    let where  = 'WHERE 1=1';
    const vals = [];
    if (search) { vals.push(`%${search}%`); where += ` AND (name ILIKE $${vals.length} OR instructor ILIKE $${vals.length})`; }
    if (level)  { vals.push(level);         where += ` AND level = $${vals.length}`; }

    const countRes = await pool.query(`SELECT COUNT(*) FROM schedule ${where}`, vals);
    const total    = parseInt(countRes.rows[0].count);

    const dataVals = [...vals, limit, offset];
    const dataRes  = await pool.query(
      `SELECT * FROM schedule ${where} ORDER BY id LIMIT $${dataVals.length - 1} OFFSET $${dataVals.length}`,
      dataVals
    );
    res.json({ rows: dataRes.rows, total });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка при получении расписания' });
  }
});

app.get('/api/schedule/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query('SELECT * FROM schedule WHERE id = $1', [id]);
    if (!result.rows.length) return res.status(404).json({ error: 'Запись не найдена' });
    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка при получении записи' });
  }
});

app.post('/api/schedule', isAdmin, async (req, res) => {
  const { name, instructor, day_of_week, time_start, hall, level } = req.body;
  try {
    const result = await pool.query(
      `INSERT INTO schedule (name, instructor, day_of_week, time_start, hall, level)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [name, instructor, day_of_week, time_start, hall, level]
    );
    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка при добавлении' });
  }
});

app.put('/api/schedule/:id', isAdmin, async (req, res) => {
  const { id } = req.params;
  const { name, instructor, day_of_week, time_start, hall, level } = req.body;
  try {
    const result = await pool.query(
      `UPDATE schedule SET name=$1, instructor=$2, day_of_week=$3,
       time_start=$4, hall=$5, level=$6 WHERE id=$7 RETURNING *`,
      [name, instructor, day_of_week, time_start, hall, level, id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Запись не найдена' });
    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка при обновлении' });
  }
});

app.delete('/api/schedule/:id', isAdmin, async (req, res) => {
  const { id } = req.params;
  try {
    await pool.query('DELETE FROM schedule WHERE id = $1', [id]);
    res.json({ message: 'Запись удалена' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка при удалении' });
  }
});

// ─── API: Экспорт в Excel ─────────────────────────────────────────────────
app.get('/api/export/schedule', isAdmin, async (req, res) => {
  const ExcelJS = require('exceljs');
  const level   = req.query.level || '';
  try {
    let query = 'SELECT * FROM schedule';
    const vals = [];
    if (level) { query += ' WHERE level = $1'; vals.push(level); }
    query += ' ORDER BY id';

    const result = await pool.query(query, vals);

    const wb = new ExcelJS.Workbook();
    const ws = wb.addWorksheet('Расписание');

    ws.columns = [
      { header: 'ID',          key: 'id',          width: 6  },
      { header: 'Тренировка',  key: 'name',         width: 25 },
      { header: 'Инструктор',  key: 'instructor',   width: 22 },
      { header: 'День',        key: 'day_of_week',  width: 14 },
      { header: 'Время',       key: 'time_start',   width: 10 },
      { header: 'Зал',         key: 'hall',         width: 15 },
      { header: 'Уровень',     key: 'level',        width: 15 },
    ];

    ws.getRow(1).font = { bold: true };
    ws.getRow(1).fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FF0F9B58' } };
    ws.getRow(1).font = { bold: true, color: { argb: 'FFFFFFFF' } };

    result.rows.forEach(r => ws.addRow(r));

    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', `attachment; filename=schedule${level ? '-' + level : ''}.xlsx`);
    await wb.xlsx.write(res);
    res.end();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка экспорта' });
  }
});

// ─── Запуск сервера ───────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`Сервер запущен: http://localhost:${PORT}`);
  console.log(`Сайт FitLife:   http://localhost:${PORT}/`);
  console.log(`Расписание:     http://localhost:${PORT}/schedule.html`);
  console.log(`Вход:           http://localhost:${PORT}/login.html`);
  console.log(`Админ-панель:   http://localhost:${PORT}/admin.html`);
});
