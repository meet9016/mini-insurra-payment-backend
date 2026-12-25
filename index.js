require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const Razorpay = require('razorpay');
const { connectDB, ensureAdminUser } = require('./db');
const User = require('./models/User');
const { verifyPassword } = require('./utils/password');

const APP_SOURCE = 'insuraa-payment-app';

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const CLIENT_URL = process.env.CLIENT_URL || 'http://localhost:5173';
const MONGODB_URI = process.env.MONGODB_URI || '';
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID;
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const AUTH_SECRET = process.env.AUTH_SECRET || '';
const AUTH_TOKEN_TTL_HOURS = Number(process.env.AUTH_TOKEN_TTL_HOURS) || 24;

if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
  console.error(
    'Missing RAZORPAY_KEY_ID or RAZORPAY_KEY_SECRET in .env'
  );
  process.exit(1);
}

if (!MONGODB_URI || !AUTH_SECRET) {
  console.error('Missing MONGODB_URI or AUTH_SECRET in .env');
  process.exit(1);
}

const razorpay = new Razorpay({
  key_id: RAZORPAY_KEY_ID,
  key_secret: RAZORPAY_KEY_SECRET,
});

const allowedOrigins = CLIENT_URL.split(',')
  .map((origin) => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const corsOptions = {
  origin: (origin, callback) => {
    const normalizedOrigin =
      typeof origin === 'string' ? origin.trim().replace(/\/+$/, '') : '';
    if (
      !normalizedOrigin ||
      allowedOrigins.includes('*') ||
      allowedOrigins.includes(normalizedOrigin)
    ) {
      return callback(null, true);
    }
    const err = new Error(`Origin ${origin} is not allowed by CORS`);
    err.statusCode = 403;
    return callback(err);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
};

app.use(cors(corsOptions));
app.options('*', cors(corsOptions));

// Preserve raw request body for Razorpay webhook signature verification
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString('utf8');
    },
  })
);

function timingSafeEqualHex(expectedHex, receivedHex) {
  if (typeof expectedHex !== 'string' || typeof receivedHex !== 'string') {
    return false;
  }
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const receivedBuf = Buffer.from(receivedHex, 'hex');
  if (
    expectedBuf.length === 0 ||
    expectedBuf.length !== receivedBuf.length
  ) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, receivedBuf);
}

function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function createAuthToken({ email, role = 'admin' }) {
  const now = Math.floor(Date.now() / 1000);
  const ttlSeconds = Math.max(AUTH_TOKEN_TTL_HOURS, 1) * 3600;
  const exp = now + ttlSeconds;
  const payload = Buffer.from(
    JSON.stringify({ email, role, iat: now, exp }),
    'utf8'
  ).toString('base64url');
  const signature = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payload)
    .digest('base64url');
  return { token: `${payload}.${signature}`, expiresAt: exp, email, role };
}

function verifyAuthToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 2) {
    return null;
  }
  const [payload, receivedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payload)
    .digest('base64url');
  if (!timingSafeEqualString(expectedSig, receivedSig)) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    if (!decoded || typeof decoded.exp !== 'number' || decoded.exp <= now) {
      return null;
    }
    if (typeof decoded.email !== 'string' || !decoded.email) {
      return null;
    }
    return {
      email: decoded.email,
      role: decoded.role || 'admin',
      exp: decoded.exp,
    };
  } catch (_err) {
    return null;
  }
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const [scheme, token] = authHeader.split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({
      success: false,
      message: 'Authentication required. Please log in.',
    });
  }
  const session = verifyAuthToken(token);
  if (!session) {
    return res.status(401).json({
      success: false,
      message: 'Session expired or invalid. Please log in again.',
    });
  }
  req.user = session;
  return next();
}

function formatPayment(payment, fallback = {}) {
  return {
    id: payment?.id || fallback.id || '',
    orderId: payment?.order_id || payment?.orderId || fallback.orderId || '',
    amount: Number(payment?.amount ?? fallback.amount ?? 0),
    currency: payment?.currency || fallback.currency || 'INR',
    status: payment?.status || fallback.status || 'captured',
    method: payment?.method || fallback.method || 'N/A',
    email: payment?.email || fallback.email || '',
    contact: payment?.contact || fallback.contact || '',
    description: payment?.description || fallback.description || '',
    errorDescription:
      payment?.error_description || fallback.errorDescription || '',
    verified: Boolean(
      fallback.verified ??
        (payment?.status === 'captured' || payment?.status === 'authorized')
    ),
    createdAt:
      payment?.created_at ||
      payment?.createdAt ||
      fallback.createdAt ||
      Math.floor(Date.now() / 1000),
  };
}

function buildPaymentSummary(payments) {
  const startOfToday = new Date();
  startOfToday.setHours(0, 0, 0, 0);
  const startOfTodaySec = Math.floor(startOfToday.getTime() / 1000);

  let totalAmount = 0;
  let capturedCount = 0;
  let capturedAmount = 0;
  let authorizedCount = 0;
  let authorizedAmount = 0;
  let failedCount = 0;
  let failedAmount = 0;
  let refundedCount = 0;
  let refundedAmount = 0;
  let todayCount = 0;
  let todayAmount = 0;
  const methods = {};

  for (const item of payments) {
    const amt = Number(item.amount || 0);
    totalAmount += amt;

    const methodKey = String(item.method || 'unknown').toLowerCase();
    if (!methods[methodKey]) {
      methods[methodKey] = { name: methodKey, count: 0, amount: 0 };
    }
    methods[methodKey].count += 1;
    if (item.status === 'captured') {
      methods[methodKey].amount += amt;
    }

    if (item.status === 'captured') {
      capturedCount += 1;
      capturedAmount += amt;
      if (Number(item.createdAt || 0) >= startOfTodaySec) {
        todayCount += 1;
        todayAmount += amt;
      }
    } else if (item.status === 'authorized') {
      authorizedCount += 1;
      authorizedAmount += amt;
    } else if (item.status === 'failed') {
      failedCount += 1;
      failedAmount += amt;
    } else if (item.status === 'refunded') {
      refundedCount += 1;
      refundedAmount += amt;
    }
  }

  const totalCount = payments.length;
  return {
    totalCount,
    totalAmount,
    capturedCount,
    capturedAmount,
    authorizedCount,
    authorizedAmount,
    failedCount,
    failedAmount,
    refundedCount,
    refundedAmount,
    todayCount,
    todayAmount,
    avgCapturedAmount:
      capturedCount > 0 ? Math.round(capturedAmount / capturedCount) : 0,
    successRate:
      totalCount > 0 ? Math.round((capturedCount / totalCount) * 100) : 0,
    methods: Object.values(methods).sort((a, b) => b.count - a.count),
  };
}

async function listAppPayments({ count = 50, skip = 0 } = {}) {
  const BATCH_SIZE = 100;
  const MAX_PAGES = 10;
  const paymentsById = new Map();
  let orderSkip = 0;
  let truncated = false;

  for (let page = 0; page < MAX_PAGES; page += 1) {
    const batch = await razorpay.orders.all({
      count: BATCH_SIZE,
      skip: orderSkip,
      'expand[]': 'payments',
    });

    const orders = Array.isArray(batch?.items) ? batch.items : [];
    for (const order of orders) {
      if (order?.notes?.appSource !== APP_SOURCE) continue;
      const orderPayments = Array.isArray(order?.payments?.items)
        ? order.payments.items
        : [];
      for (const payment of orderPayments) {
        if (!payment?.id || paymentsById.has(payment.id)) continue;
        paymentsById.set(
          payment.id,
          formatPayment(payment, {
            orderId: order.id,
            description: order?.notes?.description || '',
          })
        );
      }
    }

    if (orders.length < BATCH_SIZE) {
      break;
    }

    orderSkip += orders.length;
    if (page === MAX_PAGES - 1) {
      truncated = true;
    }
  }

  const sorted = Array.from(paymentsById.values()).sort(
    (a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0)
  );
  const items = sorted.slice(skip, skip + count);
  return {
    total: sorted.length,
    items,
    hasMore: skip + items.length < sorted.length || truncated,
    summary: buildPaymentSummary(sorted),
  };
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'razorpay-payment-server' });
});

// Authentication endpoints (backed by MongoDB)
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const normalizedEmail =
      typeof email === 'string' ? email.trim().toLowerCase() : '';
    const rawPassword = typeof password === 'string' ? password : '';

    if (!normalizedEmail || !rawPassword) {
      return res.status(400).json({
        success: false,
        message: 'Email and password are required.',
      });
    }

    const user = await User.findOne({ email: normalizedEmail });
    if (!user || !verifyPassword(rawPassword, user.passwordHash)) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password.',
      });
    }

    const session = createAuthToken({ email: user.email, role: user.role });
    return res.json({
      success: true,
      token: session.token,
      expiresAt: session.expiresAt,
      user: { email: session.email, role: session.role },
    });
  } catch (error) {
    console.error('Login error:', error);
    return res.status(500).json({
      success: false,
      message: 'Server error while logging in.',
    });
  }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  return res.json({
    success: true,
    user: { email: req.user.email, role: req.user.role },
    expiresAt: req.user.exp,
  });
});

app.post('/api/auth/logout', requireAuth, (_req, res) => {
  return res.json({
    success: true,
    message: 'Logged out successfully.',
  });
});

// Expose only the public Razorpay Key ID to the frontend
app.get('/api/razorpay/key', requireAuth, (_req, res) => {
  res.json({ keyId: RAZORPAY_KEY_ID });
});

// Step 1: Create a Razorpay order
app.post('/api/razorpay/create-order', requireAuth, async (req, res) => {
  try {
    const {
      amount,
      currency = 'INR',
      receipt,
      notes = {},
    } = req.body || {};

    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount < 1) {
      return res.status(400).json({
        success: false,
        message: 'Amount must be a valid number of at least 1.',
      });
    }

    // Razorpay expects amount in the smallest currency unit (paise for INR)
    const amountInSubunits = Math.round(numericAmount * 100);
    const maxAmountInSubunits = 50000000; // ₹5,00,000 test safeguard
    if (amountInSubunits > maxAmountInSubunits) {
      return res.status(400).json({
        success: false,
        message: 'Amount exceeds the maximum allowed limit (5,00,000).',
      });
    }

    const safeNotes = typeof notes === 'object' && notes !== null ? notes : {};
    const orderPayload = {
      amount: amountInSubunits,
      currency: String(currency).toUpperCase(),
      receipt:
        receipt || `rcpt_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      notes: {
        ...safeNotes,
        appSource: APP_SOURCE,
      },
    };

    const order = await razorpay.orders.create(orderPayload);

    return res.status(201).json({
      success: true,
      keyId: RAZORPAY_KEY_ID,
      order: {
        id: order.id,
        amount: order.amount,
        currency: order.currency,
        receipt: order.receipt,
        status: order.status,
      },
    });
  } catch (error) {
    console.error('Create order error:', error?.error || error);
    const statusCode = error?.statusCode || 500;
    const message =
      error?.error?.description ||
      error?.message ||
      'Unable to create Razorpay order.';
    return res.status(statusCode).json({
      success: false,
      message,
    });
  }
});

// Step 2: Verify payment signature after Razorpay Checkout succeeds
app.post('/api/razorpay/verify-payment', requireAuth, async (req, res) => {
  try {
    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
    } = req.body || {};

    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
      return res.status(400).json({
        success: false,
        verified: false,
        message:
          'Missing razorpay_order_id, razorpay_payment_id, or razorpay_signature.',
      });
    }

    const body = `${razorpay_order_id}|${razorpay_payment_id}`;
    const expectedSignature = crypto
      .createHmac('sha256', RAZORPAY_KEY_SECRET)
      .update(body)
      .digest('hex');

    const isAuthentic = timingSafeEqualHex(
      expectedSignature,
      razorpay_signature
    );

    if (!isAuthentic) {
      return res.status(400).json({
        success: false,
        verified: false,
        message: 'Invalid payment signature. Verification failed.',
      });
    }

    // Fetch payment details from Razorpay to return authoritative status/method
    let paymentDetails = null;
    try {
      const payment = await razorpay.payments.fetch(razorpay_payment_id);
      paymentDetails = {
        id: payment.id,
        orderId: payment.order_id,
        amount: payment.amount,
        currency: payment.currency,
        status: payment.status,
        method: payment.method,
        email: payment.email,
        contact: payment.contact,
        description: payment.description || '',
        createdAt: payment.created_at,
      };
    } catch (fetchErr) {
      console.warn(
        'Signature verified, but fetching payment details failed:',
        fetchErr?.error?.description || fetchErr?.message
      );
    }

    const savedPayment = formatPayment(paymentDetails, {
      id: razorpay_payment_id,
      orderId: razorpay_order_id,
      amount: 0,
      currency: 'INR',
      status: 'captured',
      method: 'N/A',
      errorDescription: '',
      verified: true,
    });

    return res.json({
      success: true,
      verified: true,
      message: 'Payment verified successfully.',
      paymentId: razorpay_payment_id,
      orderId: razorpay_order_id,
      payment: savedPayment,
    });
  } catch (error) {
    console.error('Verify payment error:', error);
    return res.status(500).json({
      success: false,
      verified: false,
      message: 'Server error while verifying payment.',
    });
  }
});

// Record a failed payment attempt initiated from this app
app.post('/api/razorpay/record-failure', requireAuth, async (req, res) => {
  try {
    const {
      orderId,
      paymentId,
      amount,
      currency = 'INR',
      description = '',
      errorDescription = '',
    } = req.body || {};

    if (!orderId || !paymentId) {
      return res.status(400).json({
        success: false,
        message: 'orderId and paymentId are required.',
      });
    }

    // Only accept failures for orders created by this app
    let order;
    try {
      order = await razorpay.orders.fetch(orderId);
    } catch (orderErr) {
      if (orderErr?.statusCode === 404 || orderErr?.statusCode === 400) {
        return res.status(403).json({
          success: false,
          message: 'Order does not belong to this app.',
        });
      }
      throw orderErr;
    }

    if (order?.notes?.appSource !== APP_SOURCE) {
      return res.status(403).json({
        success: false,
        message: 'Order does not belong to this app.',
      });
    }

    let paymentDetails = null;
    try {
      paymentDetails = await razorpay.payments.fetch(paymentId);
    } catch (_err) {
      // Fallback to payload details if Razorpay lookup fails
    }

    const saved = formatPayment(paymentDetails, {
      id: paymentId,
      orderId,
      amount: Number(amount || 0),
      currency,
      status: 'failed',
      method: 'N/A',
      description: description || order?.notes?.description || '',
      errorDescription: errorDescription || 'Payment failed.',
      verified: false,
    });

    return res.status(201).json({
      success: true,
      payment: saved,
    });
  } catch (error) {
    console.error('Record failure error:', error);
    return res.status(500).json({
      success: false,
      message: 'Unable to record failed payment.',
    });
  }
});

// Fetch list of payments made in THIS app only (directly from Razorpay)
app.get('/api/razorpay/payments', requireAuth, async (req, res) => {
  try {
    const rawCount = Number(req.query.count);
    const rawSkip = Number(req.query.skip);
    const count = Number.isFinite(rawCount)
      ? Math.min(Math.max(Math.trunc(rawCount), 1), 100)
      : 50;
    const skip = Number.isFinite(rawSkip) ? Math.max(Math.trunc(rawSkip), 0) : 0;

    const { total, items, hasMore, summary } = await listAppPayments({ count, skip });

    return res.json({
      success: true,
      count: items.length,
      total,
      items,
      hasMore,
      summary,
    });
  } catch (error) {
    console.error('List payments error:', error?.error || error);
    const statusCode = error?.statusCode || 500;
    return res.status(statusCode).json({
      success: false,
      message:
        error?.error?.description ||
        error?.message ||
        'Unable to load payment list.',
    });
  }
});

// Optional: Fetch payment status directly from Razorpay
app.get('/api/razorpay/payment/:paymentId', requireAuth, async (req, res) => {
  try {
    const { paymentId } = req.params;
    const payment = await razorpay.payments.fetch(paymentId);

    return res.json({
      success: true,
      payment: {
        id: payment.id,
        orderId: payment.order_id,
        amount: payment.amount,
        currency: payment.currency,
        status: payment.status,
        method: payment.method,
        email: payment.email,
        contact: payment.contact,
        description: payment.description,
        createdAt: payment.created_at,
      },
    });
  } catch (error) {
    console.error('Fetch payment error:', error?.error || error);
    const statusCode = error?.statusCode || 500;
    return res.status(statusCode).json({
      success: false,
      message:
        error?.error?.description ||
        error?.message ||
        'Unable to fetch payment details.',
    });
  }
});

// Optional: Webhook handler for asynchronous Razorpay events
app.post('/api/razorpay/webhook', (req, res) => {
  if (!RAZORPAY_WEBHOOK_SECRET) {
    return res.status(503).json({
      success: false,
      message: 'RAZORPAY_WEBHOOK_SECRET is not configured on the server.',
    });
  }

  const receivedSignature = req.headers['x-razorpay-signature'];
  const expectedSignature = crypto
    .createHmac('sha256', RAZORPAY_WEBHOOK_SECRET)
    .update(req.rawBody || '')
    .digest('hex');

  if (!timingSafeEqualHex(expectedSignature, receivedSignature)) {
    return res.status(400).json({
      success: false,
      message: 'Invalid webhook signature.',
    });
  }

  const event = req.body?.event;
  console.log('Verified Razorpay webhook event:', event);

  // Handle events like payment.captured, payment.failed, order.paid here
  return res.json({ received: true, event });
});

app.use((err, _req, res, _next) => {
  const statusCode = err?.statusCode || 500;
  return res.status(statusCode).json({
    success: false,
    message: err?.message || 'Internal server error.',
  });
});

async function startServer() {
  try {
    await connectDB(MONGODB_URI);
    await ensureAdminUser({
      email: ADMIN_EMAIL || 'admin@insuraa.com',
      password: ADMIN_PASSWORD || 'Insuraa@123',
    });

    app.listen(PORT, () => {
      console.log(`Razorpay server running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error('Failed to start server:', error.message);
    process.exit(1);
  }
}

startServer();
