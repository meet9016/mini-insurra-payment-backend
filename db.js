const mongoose = require('mongoose');
const User = require('./models/User');
const { hashPassword } = require('./utils/password');

async function connectDB(mongoUri) {
  if (!mongoUri) {
    throw new Error('Missing MONGODB_URI in .env');
  }
  await mongoose.connect(mongoUri);
  console.log(`Connected to MongoDB database: ${mongoose.connection.name}`);
}

async function ensureAdminUser({ email, password }) {
  const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  if (!normalizedEmail || !password) {
    return null;
  }

  const existing = await User.findOne({ email: normalizedEmail });
  if (existing) {
    return { user: existing, created: false };
  }

  const user = await User.create({
    email: normalizedEmail,
    passwordHash: hashPassword(password),
    role: 'admin',
  });
  console.log(`Seeded admin user: ${user.email}`);
  return { user, created: true };
}

module.exports = {
  connectDB,
  ensureAdminUser,
};
