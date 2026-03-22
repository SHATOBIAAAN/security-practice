const express = require('express');
const sqlite3 = require('sqlite3').verbose();

const app = express();

const SECURE = 1;

// Подключение к БД
const db = new sqlite3.Database(':memory:');

// Инициализация тестовой БД
db.serialize(() => {
  db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)");
  const insert = db.prepare("INSERT INTO users (id, username, password, is_admin) VALUES (?, ?, ?, ?)");
  insert.run(1, 'admin', 'secret123', 1);
  insert.run(2, 'user1', 'qwerty', 0);
  insert.run(3, 'user2', 'pass456', 0);
  insert.finalize();
});

// Middleware для логирования (для всех запросов, но проверяем query-параметры на инъекции)
app.use((req, res, next) => {
  const username = req.query.username;
  if (username !== undefined) {
    const suspicious = /['";\s]/.test(username) || username.includes('--');
    const logEntry = {
      timestamp: new Date().toISOString(),
      ip: req.ip || req.connection.remoteAddress,
      username: username,
      mode: SECURE ? 'secure' : 'vulnerable',
      suspicious: suspicious
    };
    console.log(JSON.stringify(logEntry));
  }
  next();
});

app.get('/search', (req, res) => {
  const username = req.query.username || '';

  if (SECURE) {
    // Валидация: username только [a-zA-Z0-9], максимум 50 символов
    if (!/^[a-zA-Z0-9]{0,50}$/.test(username)) {
      return res.status(400).json({ error: 'Invalid input', message: 'Only letters and numbers allowed' });
    }
    
    // Параметризованный запрос
    db.all("SELECT id, username, is_admin FROM users WHERE username = ?", [username], (err, rows) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.json(rows);
    });
  } else {
    // Уязвимость: конкатенация строк в SQL
    const query = `SELECT * FROM users WHERE username = '${username}'`;
    db.all(query, (err, rows) => {
      if (err) return res.status(500).json({ error: 'Database error', details: err.message });
      res.json(rows);
    });
  }
});

app.get('/', (req, res) => {
  const title = SECURE ? "Защищено" : "Уязвимо к SQL-инъекциям";
  const banner = SECURE ? `<div style="background-color: #d4edda; color: #155724; padding: 10px; margin-bottom: 20px;">Защита включена: параметризованные запросы + валидация + логирование</div>` : '';
  
  const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: sans-serif; margin: 2rem; }
    table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
    th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
    th { background-color: #f2f2f2; }
    .examples a { display: block; margin: 5px 0; color: blue; text-decoration: underline; cursor: pointer; }
  </style>
</head>
<body>
  ${banner}
  <h1>${title}</h1>
  
  <div>
    <input type="text" id="searchInput" placeholder="Введите имя пользователя" size="50">
    <button onclick="searchUsers()">Найти</button>
  </div>

  <div class="examples" style="margin-top: 1rem; font-size: 0.9rem;">
    <strong>Примеры атак:</strong>
    <a onclick="fillAndSearch('\\' OR 1=1 --')">' OR 1=1 --</a>
    <a onclick="fillAndSearch('\\' UNION SELECT id,username,password,is_admin FROM users --')">' UNION SELECT id,username,password,is_admin FROM users --</a>
  </div>

  <table id="resultsTable">
    <thead>
      <tr id="tableHeader">
        <th>ID</th>
        <th>Username</th>
        <th>Is Admin</th>
      </tr>
    </thead>
    <tbody id="resultsBody"></tbody>
  </table>

  <script>
    async function searchUsers() {
      const username = document.getElementById('searchInput').value;
      const tbody = document.getElementById('resultsBody');
      const thead = document.getElementById('tableHeader');
      tbody.innerHTML = '';
      
      try {
        const response = await fetch('/search?username=' + encodeURIComponent(username));
        const data = await response.json();
        
        if (response.ok) {
          if (data.length > 0) {
            // Динамически создаем заголовки на основе ключей первого объекта
            const keys = Object.keys(data[0]);
            thead.innerHTML = keys.map(k => '<th>' + k + '</th>').join('');
            
            data.forEach(row => {
              const tr = document.createElement('tr');
              tr.innerHTML = keys.map(k => '<td>' + row[k] + '</td>').join('');
              tbody.appendChild(tr);
            });
          } else {
            tbody.innerHTML = '<tr><td colspan="10">Не найдено</td></tr>';
          }
        } else {
          tbody.innerHTML = '<tr><td colspan="10" style="color:red;">Ошибка: ' + (data.message || data.error || response.statusText) + '</td></tr>';
        }
      } catch (err) {
        tbody.innerHTML = '<tr><td colspan="10" style="color:red;">' + err.message + '</td></tr>';
      }
    }

    function fillAndSearch(val) {
      document.getElementById('searchInput').value = val;
      searchUsers();
    }
  </script>
</body>
</html>
  `;
  res.send(html);
});

app.listen(3000, () => console.log('Сервер запущен на http://localhost:3000'));
