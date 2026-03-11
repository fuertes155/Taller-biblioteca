require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

// --- Base de datos simulada ---
const users = [
  { 
    id: 1, 
    email: process.env.EMAIL_USER, // Reemplazar en .env con tu correo real
    password: 'admin123', 
    role: 'admin',
    books: []
  },
  { 
    id: 2, 
    email: process.env.EMAIL_USER, // Reemplazar en .env con tu correo real
    password: 'user123', 
    role: 'estudiante',
    books: ['Don Quijote', 'Cien años de soledad', 'Rayuela', 'Crónica de una muerte anunciada']
  }
];

// Almacén temporal de códigos 2FA y Refresh Tokens
const loginCodes = new Map(); // email -> { code, expires, userId }
const refreshTokensStore = new Set(); // Conjunto de refresh tokens válidos

// --- Configuración de Nodemailer ---
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// --- Misión 1: El Filtro de Entrada (2FA) ---
app.post('/login-paso1', async (req, res) => {
  const { email, password } = req.body;
  const user = users.find(u => u.email === email && u.password === password);

  if (!user) {
    return res.status(401).json({ message: 'Credenciales inválidas' });
  }

  // Generar código de 4 dígitos
  const code = Math.floor(1000 + Math.random() * 9000).toString();
  loginCodes.set(email, { code, expires: Date.now() + 5 * 60 * 1000, userId: user.id }); // Expira en 5 min

  try {
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Tu código de seguridad de la biblioteca',
      text: `Tu código de acceso es: ${code}`
    });
    res.json({ message: 'Código de verificación enviado al correo' });
  } catch (error) {
    console.error('Error enviando correo:', error);
    res.status(500).json({ message: 'Error al enviar el código de verificación' });
  }
});

// --- Misión 2: El Pasaporte de 15 Segundos (JWT) ---
app.post('/login-paso2', (req, res) => {
  const { email, code } = req.body;
  const storedData = loginCodes.get(email);

  if (!storedData || storedData.code !== code || storedData.expires < Date.now()) {
    return res.status(401).json({ message: 'Código inválido o expirado' });
  }

  const user = users.find(u => u.id === storedData.userId);
  loginCodes.delete(email); // Limpiar código usado

  const userData = { id: user.id, role: user.role };
  
  // Access Token: 15 segundos
  const accessToken = jwt.sign(userData, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '15s' });
  
  // Refresh Token: 1 día
  const refreshToken = jwt.sign(userData, process.env.REFRESH_TOKEN_SECRET, { expiresIn: '1d' });
  
  refreshTokensStore.add(refreshToken);

  res.json({ accessToken, refreshToken });
});

// --- Misión 3: Rutas Protegidas y Roles ---

// Middleware de autenticación
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ message: 'Token no proporcionado' });

  jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: 'Token inválido o expirado' });
    req.user = user;
    next();
  });
}

// Ruta para estudiantes
app.get('/mi-espacio', authenticateToken, (req, res) => {
  if (req.user.role !== 'estudiante') {
    return res.status(403).json({ message: 'Acceso denegado: Se requiere rol de estudiante' });
  }
  
  const user = users.find(u => u.id === req.user.id);
  res.json({ 
    message: 'Bienvenido a tu espacio personal',
    librosPrestados: user.books 
  });
});

// Ruta para administradores
app.get('/dashboard-admin', authenticateToken, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Acceso denegado: Se requiere rol de administrador' });
  }

  res.json({
    message: 'Bienvenido al Dashboard de Administración',
    inventario: [
      { titulo: 'Don Quijote', stock: 5, autor: 'Miguel de Cervantes' },
      { titulo: 'Cien años de soledad', stock: 3, autor: 'Gabriel García Márquez' },
      { titulo: 'El Principito', stock: 10, autor: 'Antoine de Saint-Exupéry' },
      { titulo: 'Rayuela', stock: 4, autor: 'Julio Cortázar' },
      { titulo: 'Crónica de una muerte anunciada', stock: 7, autor: 'Gabriel García Márquez' },
      { titulo: 'Pedro Páramo', stock: 2, autor: 'Juan Rulfo' },
      { titulo: 'Ficciones', stock: 6, autor: 'Jorge Luis Borges' },
      { titulo: 'La casa de los espíritus', stock: 8, autor: 'Isabel Allende' }
    ]
  });
});

// --- Misión 4: Endpoint de Refresh Token ---
app.post('/refresh-token', (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken || !refreshTokensStore.has(refreshToken)) {
    return res.status(403).json({ message: 'Refresh Token inválido' });
  }

  jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET, (err, user) => {
    if (err) {
      refreshTokensStore.delete(refreshToken);
      return res.status(403).json({ message: 'Refresh Token expirado o inválido' });
    }

    const userData = { id: user.id, role: user.role };
    const accessToken = jwt.sign(userData, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '15s' });

    res.json({ accessToken });
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor de la biblioteca corriendo en http://localhost:${PORT}`);
});
