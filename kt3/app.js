const express = require('express');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');

const app = express();

const SECURE = 1;

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.set('view engine', 'ejs');

let user = {
    id: 1,
    email: 'user@example.com'
};

const csrfProtection = csrf({ cookie: true });

if (SECURE) {
    app.use(csrfProtection);
}

app.get('/', (req, res) => {
    res.render('profile', {
        email: user.email,
        secure: SECURE,
        csrfToken: SECURE ? req.csrfToken() : null
    });
});

app.post('/update-email', (req, res, next) => {
    const { email } = req.body;
    
    if (SECURE) {
        const origin = req.get('Origin');
        const referer = req.get('Referer');
        
        const isValidSource = (origin && origin === 'http://localhost:3000') || 
                              (referer && referer.startsWith('http://localhost:3000/'));
                              
        if (!isValidSource && (origin || referer)) {
            return res.status(403).send('Forbidden: Invalid Origin or Referer');
        }
        
        if (!email || email.length > 100 || !email.includes('@')) {
            return res.status(400).send('Bad Request: Invalid email format');
        }
    }

    user.email = email;
    res.redirect('/');
});

app.use((err, req, res, next) => {
    if (err.code === 'EBADCSRFTOKEN') {
        res.status(403).send('Forbidden: Invalid CSRF Token');
    } else {
        next(err);
    }
});

app.listen(3000, () => console.log('Сервер запущен на http://localhost:3000'));
