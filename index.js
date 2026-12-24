require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const Razorpay = require('razorpay');
const { recordOrder, hasOrder, upsertPayment, listPayments } = require('./store');

const APP_SOURCE = 'insuraa-payment-app';

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const CLIENT_URL = process.env.CLIENT_URL || 'http://localhost:5173';
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID;
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET;

if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
  console.error(
    'Missing RAZORPAY_KEY_ID or RAZORPAY_KEY_SECRET in server/.env'
  );
  process.exit(1);
}

const razorpay = new Razorpay({
  key_id: RAZORPAY_KEY_ID,
  key_secret: RAZORPAY_KEY_SECRET,
});

const allowedOrigins = CLIENT_URL.split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error(`Origin ${origin} is not allowed by CORS`));
    },
    credentials: true,
  })
);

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

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'razorpay-payment-server' });
});

// Expose only the public Razorpay Key ID to the frontend
app.get('/api/razorpay/key', (_req, res) => {
  res.json({ keyId: RAZORPAY_KEY_ID });
});

// Step 1: Create a Razorpay order
app.post('/api/razorpay/create-order', async (req, res) => {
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

    // Track this order so only payments initiated from this app are recorded/listed
    recordOrder({
      id: order.id,
      amount: order.amount,
      currency: order.currency,
      receipt: order.receipt,
      description: safeNotes.description || '',
    });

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
app.post('/api/razorpay/verify-payment', async (req, res) => {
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

    // Save verified payment into this app's local payment history
    const savedPayment = upsertPayment({
      id: razorpay_payment_id,
      orderId: razorpay_order_id,
      amount: paymentDetails?.amount ?? 0,
      currency: paymentDetails?.currency ?? 'INR',
      status: paymentDetails?.status ?? 'captured',
      method: paymentDetails?.method ?? 'N/A',
      email: paymentDetails?.email ?? '',
      contact: paymentDetails?.contact ?? '',
      description: paymentDetails?.description ?? '',
      errorDescription: '',
      verified: true,
      createdAt: paymentDetails?.createdAt,
    });

    return res.json({
      success: true,
      verified: true,
      message: 'Payment verified successfully.',
      paymentId: razorpay_payment_id,
      orderId: razorpay_order_id,
      payment: savedPayment || paymentDetails,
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
app.post('/api/razorpay/record-failure', async (req, res) => {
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
    if (!hasOrder(orderId)) {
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

    const saved = upsertPayment({
      id: paymentId,
      orderId,
      amount: paymentDetails?.amount ?? Number(amount || 0),
      currency: paymentDetails?.currency ?? currency,
      status: paymentDetails?.status ?? 'failed',
      method: paymentDetails?.method ?? 'N/A',
      email: paymentDetails?.email ?? '',
      contact: paymentDetails?.contact ?? '',
      description: paymentDetails?.description ?? description,
      errorDescription:
        paymentDetails?.error_description || errorDescription || 'Payment failed.',
      verified: false,
      createdAt: paymentDetails?.created_at,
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

// Fetch list of payments made in THIS app only
app.get('/api/razorpay/payments', (req, res) => {
  try {
    const rawCount = Number(req.query.count);
    const rawSkip = Number(req.query.skip);
    const count = Number.isFinite(rawCount)
      ? Math.min(Math.max(Math.trunc(rawCount), 1), 100)
      : 50;
    const skip = Number.isFinite(rawSkip) ? Math.max(Math.trunc(rawSkip), 0) : 0;

    const { total, items, hasMore } = listPayments({ count, skip });

    return res.json({
      success: true,
      count: items.length,
      total,
      items,
      hasMore,
    });
  } catch (error) {
    console.error('List payments error:', error);
    return res.status(500).json({
      success: false,
      message: 'Unable to load payment list.',
    });
  }
});

// Optional: Fetch payment status directly from Razorpay
app.get('/api/razorpay/payment/:paymentId', async (req, res) => {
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

app.listen(PORT, () => {
  console.log(`Razorpay server running at http://localhost:${PORT}`);
});
