const express = require('express');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');
const helmet = require('helmet');

const app = express();

const SECURE = 1;

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: true }));

if (SECURE) {
  app.use(helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"]
    }
  }));
}

const comments = [];

app.get('/', (req, res) => {
  res.render('index', { comments, secure: SECURE });
});

app.post('/comment', (req, res) => {
  let text = req.body.text || '';

  if (SECURE) {
    if (text.length > 200) {
      return res.redirect('/');
    }
    text = DOMPurify.sanitize(text);
  }

  comments.push(text);
  res.redirect('/');
});

app.listen(3000, () => console.log('Сервер запущен на http://localhost:3000'));
