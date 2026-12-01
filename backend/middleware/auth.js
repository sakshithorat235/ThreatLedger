const jwt = require('jsonwebtoken');
const User = require('../models/user');

function createAuth(secret) {
  function readToken(req) {
    const header = req.headers.authorization;
    if (header && header.startsWith('Bearer ')) return header.slice(7);
    // EventSource cannot set headers, so the SSE stream passes it as a query param.
    if (typeof req.query?.token === 'string') return req.query.token;
    return null;
  }

  function requireAuth(req, res, next) {
    const token = readToken(req);
    if (!token) return res.status(401).json({ success: false, message: 'Please sign in first.' });
    try {
      req.user = jwt.verify(token, secret);
      return next();
    } catch {
      return res.status(401).json({ success: false, message: 'Your session has expired. Please sign in again.' });
    }
  }

  // Checks the user's *current* role in the database, so role changes take
  // effect immediately without signing in again. Must follow requireAuth.
  // requireRole() with no roles just loads req.currentUser.
  function requireRole(...roles) {
    return async (req, res, next) => {
      const user = await User.findById(req.user.id, { password: 0 }).lean();
      if (!user) return res.status(401).json({ success: false, message: 'Account no longer exists.' });
      req.currentUser = user;
      if (roles.length && !roles.includes(user.role)) {
        return res.status(403).json({ success: false, message: `This action requires the ${roles.join(' or ')} role.` });
      }
      return next();
    };
  }

  function signToken(user) {
    return jwt.sign({ id: user._id.toString(), name: user.name, role: user.role }, secret, { expiresIn: '8h' });
  }

  return { requireAuth, requireRole, signToken };
}

// Small in-memory limiter for credential endpoints.
function rateLimit({ windowMs, max, key }) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const k = key(req);
    const entry = hits.get(k);
    if (!entry || entry.reset < now) {
      hits.set(k, { count: 1, reset: now + windowMs });
      if (hits.size > 10000) for (const [hk, v] of hits) if (v.reset < now) hits.delete(hk);
      return next();
    }
    entry.count++;
    if (entry.count > max) {
      res.set('Retry-After', String(Math.ceil((entry.reset - now) / 1000)));
      return res.status(429).json({ success: false, message: 'Too many attempts. Please wait a few minutes.' });
    }
    return next();
  };
}

module.exports = { createAuth, rateLimit };
