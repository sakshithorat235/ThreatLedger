const express = require('express');
const bcrypt = require('bcryptjs');
const User = require('../models/user');
const { rateLimit } = require('../middleware/auth');

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function publicUser(user) {
  return { id: user._id, name: user.name, email: user.email, role: user.role };
}

module.exports = function authRoutes({ auth }) {
  const router = express.Router();
  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    key: (req) => `${req.ip}:${String(req.body?.email || '').toLowerCase()}`,
  });

  router.post('/register', limiter, async (req, res) => {
    const { name, email, password } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || name.length > 80) {
      return res.status(400).json({ success: false, message: 'Please enter your name.' });
    }
    if (typeof email !== 'string' || !EMAIL.test(email.trim())) {
      return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
    }
    if (typeof password !== 'string' || password.length < 8 || password.length > 200) {
      return res.status(400).json({ success: false, message: 'Password must be at least 8 characters.' });
    }

    const normalizedEmail = email.trim().toLowerCase();
    if (await User.exists({ email: normalizedEmail })) {
      return res.status(409).json({ success: false, message: 'An account with this email already exists.' });
    }

    // The first analyst to join a node administers it.
    const role = (await User.estimatedDocumentCount()) === 0 ? 'admin' : 'analyst';
    try {
      const user = await User.create({
        name: name.trim(),
        email: normalizedEmail,
        password: await bcrypt.hash(password, 12),
        role,
      });
      return res.status(201).json({ success: true, token: auth.signToken(user), user: publicUser(user) });
    } catch (err) {
      if (err.code === 11000) {
        return res.status(409).json({ success: false, message: 'An account with this email already exists.' });
      }
      throw err;
    }
  });

  router.post('/login', limiter, async (req, res) => {
    const { email, password } = req.body || {};
    if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required.' });
    }
    const user = await User.findOne({ email: email.trim().toLowerCase() });
    const valid = user && (await bcrypt.compare(password, user.password));
    if (!valid) return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    return res.json({ success: true, token: auth.signToken(user), user: publicUser(user) });
  });

  router.get('/me', auth.requireAuth, async (req, res) => {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(401).json({ success: false, message: 'Account no longer exists.' });
    return res.json({ success: true, user: publicUser(user) });
  });

  return router;
};
