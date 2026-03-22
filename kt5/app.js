const express = require('express');
const bcrypt = require('bcryptjs');

const app = express();
app.use(express.json());

const SECURE = false;

let users = [
  { id: 1, username: 'admin', password: 'secret123', email: 'admin@test.com', role: 'admin' },
  { id: 2, username: 'user1', password: 'qwerty', email: 'user1@test.com', role: 'user' }
];

if (SECURE) {
  users.forEach(user => {
    user.password = bcrypt.hashSync(user.password, 10);
  });
}

function checkAdmin(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || authHeader !== 'Bearer admin_token') {
    return res.status(403).json({ error: 'Forbidden', message: 'Admin token required' });
  }
  next();
}

app.get('/users', (req, res) => {
  if (SECURE) {
    const safeUsers = users.map(user => ({
      username: user.username,
      email: user.email,
      role: user.role
    }));
    res.json(safeUsers);
  } else {
    res.json(users);
  }
});

app.put('/users/:id', (req, res) => {
  const userId = parseInt(req.params.id);
  const user = users.find(u => u.id === userId);
  
  if (!user) return res.status(404).json({ error: 'User not found' });
  
  const fields = Object.keys(req.body);

  if (SECURE) {
    const authHeader = req.headers.authorization;
    const allowed = authHeader === 'Bearer admin_token';
    const isValid = fields.every(field => ['email', 'password'].includes(field));
    
    // Логирование попытки PUT
    console.log(JSON.stringify({
      timestamp: new Date().toISOString(),
      ip: req.ip || req.connection.remoteAddress,
      userId: userId,
      fields: fields,
      allowed: allowed && isValid
    }));

    if (!allowed) {
      return res.status(403).json({ error: 'Forbidden', message: 'Admin token required' });
    }

    if (!isValid) {
      return res.status(400).json({ error: 'Invalid updates', message: 'Allowed fields: email, password' });
    }

    if (req.body.password) {
      req.body.password = bcrypt.hashSync(req.body.password, 10);
    }
    
    Object.assign(user, req.body);
    res.json({ username: user.username, email: user.email, role: user.role });
  } else {
    // Уязвимость: нет проверок прав и фильтрации полей
    Object.assign(user, req.body);
    res.json(user);
  }
});

app.get('/', (req, res) => {
  const title = SECURE ? "Защищено" : "Уязвимо к API атакам";
  const banner = SECURE ? `<div style="background-color: #d4edda; color: #155724; padding: 10px; margin-bottom: 20px;">Защита: фильтрация полей + проверка прав + bcrypt + логирование</div>` : '';
  
  const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: sans-serif; margin: 2rem; max-width: 800px; }
    .action-panel { border: 1px solid #ccc; padding: 1rem; margin-bottom: 1rem; border-radius: 5px; }
    pre { background: #f4f4f4; padding: 10px; border-radius: 5px; overflow-x: auto; }
    button { padding: 5px 10px; margin: 5px 0; cursor: pointer; }
    .attack-buttons button { background-color: #ffcccc; border: 1px solid #ff0000; color: #990000; }
  </style>
</head>
<body>
  ${banner}
  <h1>${title}</h1>
  
  <div class="action-panel">
    <h3>Отправка запросов</h3>
    <div>
      <label>Token (Authorization: Bearer ...):</label><br>
      <input type="text" id="tokenInput" placeholder="admin_token" style="width: 100%; margin-bottom: 10px;">
    </div>
    
    <button onclick="getUsers()">GET /users (Получить всех)</button>
    
    <div style="margin-top: 15px;">
      <h4>PUT /users/:id (Обновление)</h4>
      <label>ID пользователя:</label>
      <input type="number" id="putId" value="2" style="width: 50px;"><br><br>
      <label>JSON Body:</label><br>
      <textarea id="putBody" rows="4" style="width: 100%;">{"role":"admin"}</textarea><br>
      <button onclick="putUser()">Отправить PUT запрос</button>
    </div>
  </div>

  <div class="action-panel attack-buttons">
    <h3>Готовые примеры атак</h3>
    <button onclick="attackGet()">Получить все данные с паролями (GET /users)</button>
    <button onclick="attackRole()">Повысить роль до admin (PUT /users/2)</button>
    <button onclick="attackPassword()">Изменить чужой пароль (PUT /users/2)</button>
  </div>

  <div class="action-panel">
    <h3>Ответ сервера:</h3>
    <pre id="responseOutput">Ожидание запроса...</pre>
  </div>

  <script>
    function getHeaders() {
      const token = document.getElementById('tokenInput').value;
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers['Authorization'] = 'Bearer ' + token;
      return headers;
    }

    async function printResponse(res) {
      let data;
      try {
        data = await res.json();
      } catch (e) {
        data = await res.text();
      }
      const output = document.getElementById('responseOutput');
      output.innerText = 'Status: ' + res.status + '\\n\\n' + JSON.stringify(data, null, 2);
    }

    async function getUsers() {
      const res = await fetch('/users', { headers: getHeaders() });
      await printResponse(res);
    }

    async function putUser() {
      const id = document.getElementById('putId').value;
      const body = document.getElementById('putBody').value;
      const res = await fetch('/users/' + id, {
        method: 'PUT',
        headers: getHeaders(),
        body: body
      });
      await printResponse(res);
    }

    function attackGet() {
      document.getElementById('tokenInput').value = '';
      getUsers();
    }

    function attackRole() {
      document.getElementById('tokenInput').value = '';
      document.getElementById('putId').value = '2';
      document.getElementById('putBody').value = JSON.stringify({ role: 'admin' }, null, 2);
      putUser();
    }

    function attackPassword() {
      document.getElementById('tokenInput').value = '';
      document.getElementById('putId').value = '2';
      document.getElementById('putBody').value = JSON.stringify({ password: 'hacked' }, null, 2);
      putUser();
    }
  </script>
</body>
</html>
  `;
  res.send(html);
});

app.listen(3000, () => console.log('Сервер запущен на http://localhost:3000'));
