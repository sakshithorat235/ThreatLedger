// Node user management (admins only): list accounts and change roles.

const express = require('express');
const mongoose = require('mongoose');
const User = require('../models/user');
const Submission = require('../models/submission');

const ROLES = ['analyst', 'reviewer', 'admin'];

module.exports = function userRoutes({ auth }) {
  const router = express.Router();
  router.use(auth.requireAuth, auth.requireRole('admin'));

  router.get('/', async (req, res) => {
    const [users, counts] = await Promise.all([
      User.find({}, { password: 0 }).sort({ createdAt: 1 }).lean(),
      Submission.aggregate([{ $group: { _id: { user: '$submittedBy.userId', status: '$status' }, count: { $sum: 1 } } }]),
    ]);
    const tally = (id, status) => counts.find((c) => c._id.user === String(id) && c._id.status === status)?.count || 0;
    res.json({
      success: true,
      data: users.map((u) => ({
        id: u._id,
        name: u.name,
        email: u.email,
        role: u.role,
        createdAt: u.createdAt,
        isYou: String(u._id) === String(req.currentUser._id),
        submissions: { pending: tally(u._id, 'pending'), approved: tally(u._id, 'approved'), rejected: tally(u._id, 'rejected') },
      })),
    });
  });

  async function changeRole(req, res) {
    const role = req.body?.role;
    if (!ROLES.includes(role)) return res.status(400).json({ success: false, message: `Role must be one of: ${ROLES.join(', ')}.` });
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ success: false, message: 'User not found.' });
    if (String(req.params.id) === String(req.currentUser._id)) {
      return res.status(400).json({ success: false, message: 'You cannot change your own role. Ask another admin.' });
    }
    const target = await User.findById(req.params.id);
    if (!target) return res.status(404).json({ success: false, message: 'User not found.' });
    if (target.role === 'admin' && role !== 'admin' && (await User.countDocuments({ role: 'admin' })) <= 1) {
      return res.status(400).json({ success: false, message: 'A node must keep at least one admin.' });
    }
    target.role = role;
    await target.save();
    res.json({
      success: true,
      message: `${target.name} is now ${/^[aeiou]/.test(role) ? 'an' : 'a'} ${role}.`,
      data: { id: target._id, name: target.name, email: target.email, role: target.role },
    });
  }

  router.patch('/:id', changeRole);
  router.post('/:id/role', changeRole);

  return router;
};
