const cors = require('cors');
const express = require('express');
const mysql = require('mysql2/promise');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const session = require('express-session');
const bcrypt = require('bcrypt');

const app = express();
app.use(express.json());
app.use(
  cors({
    credentials: true,
    origin: ['http://localhost:8888'],
  })
);
app.use(cookieParser());

app.use(
  session({
    secret: 'secret',
    resave: false,
    saveUninitialized: true,
  })
);

const port = 8000;
const secret = 'mysecret';

let conn = null;

// function init connection mysql
const initMySQL = async () => {
  conn = await mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: 'root',
    database: 'tutorial',
  });
};

/* เราจะแก้ไข code ที่อยู่ตรงกลาง */
app.post('/api/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    const passwordHash = await bcrypt.hash(password, 10);
    const userData = {
      email,
      password: passwordHash,
    };
    const [result] = await conn.query('INSERT INTO user SET ?', userData);
    res.json({ message: 'Insert ok', result: result });
  } catch (error) {
    res.json({ message: 'Insert error', error });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [results] = await conn.query(
      'SELECT email,password FROM user WHERE email = ?',
      email
    );
    const user = results[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res
        .status(400)
        .json({ message: 'login fail (wrong email, pass)' });
    }

    // สร้าง token jwt token
    const token = jwt.sign({ email, role: 'admin' }, secret, {
      expiresIn: '1h',
    });

    res.json({ message: 'Login Successful', token });
  } catch (error) {
    console.log('error', error);
    res.status(401).json({ message: 'Login Faild', error });
  }
});

app.get('/api/users', async (req, res) => {
  try {
    const authHeader = req.headers.authorization;
    let authToken = '';
    if (authHeader) {
      authToken = authHeader.split(' ')[1];
    }
    console.log(authToken);
    const user = jwt.verify(authToken, secret);

    const [checkResults] = await conn.query(
      'SELECT * FROM user WHERE email = ?',
      user.email
    );

    if (!checkResults[0]) {
      throw { message: 'user not found' };
    }

    console.log('user', user.email);
    const [results] = await conn.query('SELECT * FROM user');
    res.json({ user: results });
  } catch (error) {
    res.status(403).json({
      message: 'authentication fail',
      error,
    });
  }
});

// Listen
app.listen(port, async () => {
  await initMySQL();
  console.log('Server started at port 8000');
});
