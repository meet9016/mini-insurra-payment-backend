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
const PORT = Number(process.env.PORT) || 5002;
const CLIENT_URL = process.env.CLIENT_URL || 'http://localhost:5173';
const MONGODB_URI = process.env.MONGODB_URI || '';
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID;
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const AUTH_SECRET = process.env.AUTH_SECRET || '';
const AUTH_TOKEN_TTL_HOURS = Number(process.env.AUTH_TOKEN_TTL_HOURS) || 24;
const INTERNAL_API_KEY = (process.env.INTERNAL_API_KEY || '').trim();
const ALLOWED_RETURN_ORIGINS = (process.env.ALLOWED_RETURN_ORIGINS || '')
  .split(',')
  .map((origin) => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);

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

const corsOptionsDelegate = (req, callback) => {
  const origin = req.headers.origin;
  const normalizedOrigin =
    typeof origin === 'string' ? origin.trim().replace(/\/+$/, '') : '';

  if (
    !normalizedOrigin ||
    allowedOrigins.includes('*') ||
    allowedOrigins.includes(normalizedOrigin) ||
    isAllowedReturnUrl(normalizedOrigin)
  ) {
    return callback(null, {
      origin: true,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization'],
    });
  }

  // Allow same-origin browser requests (e.g. POST /api/razorpay/public/verify-payment
  // sent from the HTML page served by GET /api/razorpay/create-order on the same host)
  try {
    const originHost = new URL(normalizedOrigin).host.toLowerCase();
    const requestHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    if (requestHost && originHost === requestHost) {
      return callback(null, {
        origin: true,
        credentials: true,
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization'],
      });
    }
  } catch (_err) {
    // Fall through to CORS rejection
  }

  const err = new Error(`Origin ${origin} is not allowed by CORS`);
  err.statusCode = 403;
  return callback(err);
};

app.use(cors(corsOptionsDelegate));
app.options('*', cors(corsOptionsDelegate));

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

function isAllowedReturnUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    if (ALLOWED_RETURN_ORIGINS.includes(parsed.origin)) {
      return true;
    }
    const hostname = parsed.hostname.toLowerCase();
    if (hostname === 'localhost' || hostname === '127.0.0.1') {
      return true;
    }
    if (
      parsed.protocol === 'https:' &&
      (hostname === 'insuraa.in' ||
        hostname.endsWith('.insuraa.in') ||
        hostname === 'shopno.in' ||
        hostname.endsWith('.shopno.in'))
    ) {
      return true;
    }
    return false;
  } catch (_err) {
    return false;
  }
}

function sanitizeNoteValue(value, maxLen = 200) {
  if (value === undefined || value === null) return '';
  return String(value).trim().slice(0, maxLen);
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeScriptJson(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function renderDirectRazorpayPage(config) {
  const safeConfig = safeScriptJson(config);
  const titleText = escapeHtml(config.planName ? `Pay for ${config.planName}` : 'Insuraa Checkout');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${titleText}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      background: radial-gradient(circle at top right, #dbeafe 0%, #f1f5f9 58%);
      color: #0f172a;
    }
    .card {
      width: 100%;
      max-width: 400px;
      background: #fff;
      border: 1px solid #e2e8f0;
      border-radius: 16px;
      box-shadow: 0 20px 45px -20px rgba(15, 23, 42, 0.16);
      padding: 32px 24px;
      text-align: center;
    }
    .badge {
      width: 44px;
      height: 44px;
      margin: 0 auto 12px;
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #1d4ed8;
      color: #fff;
      font-size: 20px;
      font-weight: 800;
    }
    .badge.ok {
      background: #ecfdf5;
      color: #059669;
      border: 2px solid #a7f3d0;
    }
    h1 { margin: 0 0 8px; font-size: 19px; }
    p { margin: 0; font-size: 13px; color: #64748b; line-height: 1.5; }
    .alert {
      margin-top: 14px;
      padding: 11px 13px;
      border-radius: 10px;
      background: #fef2f2;
      color: #dc2626;
      border: 1px solid #fecaca;
      font-size: 13px;
      text-align: left;
    }
    .meta {
      margin-top: 14px;
      padding: 12px;
      border-radius: 10px;
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      font-size: 12px;
      text-align: left;
      line-height: 1.7;
      word-break: break-all;
    }
    .btn {
      width: 100%;
      margin-top: 14px;
      padding: 11px 16px;
      border: none;
      border-radius: 10px;
      background: #1d4ed8;
      color: #fff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn.secondary {
      background: #fff;
      color: #0f172a;
      border: 1px solid #e2e8f0;
      margin-top: 8px;
    }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="card">
    <div id="icon" class="badge">₹</div>
    <h1 id="title">Opening Razorpay...</h1>
    <p id="message">Please wait while we launch the secure payment window.</p>
    <div id="error" class="alert hidden"></div>
    <div id="meta" class="meta hidden"></div>
    <button id="retryBtn" type="button" class="btn hidden">Retry Payment</button>
    <button id="returnBtn" type="button" class="btn secondary hidden">Return to Billing</button>
  </div>

  <script src="https://checkout.razorpay.com/v1/checkout.js"></script>
  <script>
    (function () {
      var cfg = ${safeConfig};
      var iconEl = document.getElementById('icon');
      var titleEl = document.getElementById('title');
      var msgEl = document.getElementById('message');
      var errEl = document.getElementById('error');
      var metaEl = document.getElementById('meta');
      var retryBtn = document.getElementById('retryBtn');
      var returnBtn = document.getElementById('returnBtn');

      function buildReturnUrl(params) {
        if (!cfg.returnUrl) return '';
        try {
          var url = new URL(cfg.returnUrl);
          Object.keys(params || {}).forEach(function (k) {
            var v = params[k];
            if (v !== undefined && v !== null && String(v).trim() !== '') {
              url.searchParams.set(k, String(v));
            }
          });
          return url.toString();
        } catch (_err) {
          return '';
        }
      }

      function redirectToReturn(params) {
        var target = buildReturnUrl(params);
        if (target) {
          window.location.replace(target);
          return true;
        }
        return false;
      }

      function showError(msg, paymentInfo) {
        iconEl.className = 'badge';
        iconEl.textContent = '₹';
        titleEl.textContent = 'Payment Failed';
        msgEl.textContent = 'You can retry or return to billing.';
        errEl.textContent = msg || 'Something went wrong.';
        errEl.classList.remove('hidden');
        retryBtn.classList.remove('hidden');
        if (cfg.returnUrl) {
          returnBtn.textContent = 'Return to Billing';
          returnBtn.onclick = function () {
            redirectToReturn({
              paymentStatus: 'failed',
              reason: msg || 'Payment failed.',
              orderId: (paymentInfo && paymentInfo.orderId) || cfg.order.id,
              paymentId: (paymentInfo && paymentInfo.paymentId) || '',
              planId: cfg.planId,
              planName: cfg.planName,
            });
          };
          returnBtn.classList.remove('hidden');
        }
      }

      function openCheckout() {
        errEl.classList.add('hidden');
        metaEl.classList.add('hidden');
        retryBtn.classList.add('hidden');
        returnBtn.classList.add('hidden');

        if (!window.Razorpay) {
          showError('Failed to load Razorpay Checkout SDK. Please check your internet connection.');
          return;
        }

        titleEl.textContent = 'Opening Razorpay...';
        msgEl.textContent = 'Complete your payment in the Razorpay popup.';

        var options = {
          key: cfg.keyId,
          amount: cfg.order.amount,
          currency: cfg.order.currency,
          name: 'Insuraa Payment',
          description: cfg.description || 'Insuraa Payment',
          order_id: cfg.order.id,
          prefill: {
            name: cfg.customerName || undefined,
            email: cfg.customerEmail || undefined,
            contact: cfg.customerPhone || undefined,
          },
          notes: {
            purpose: cfg.description || 'Insuraa Payment',
            planName: cfg.planName || '',
            tenantName: cfg.tenantName || '',
          },
          theme: {
            color: '#1d4ed8',
          },
          handler: async function (response) {
            titleEl.textContent = 'Verifying Payment...';
            msgEl.textContent = 'Confirming your payment with Razorpay.';
            try {
              var res = await fetch('/api/razorpay/public/verify-payment', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  razorpay_order_id: response.razorpay_order_id,
                  razorpay_payment_id: response.razorpay_payment_id,
                  razorpay_signature: response.razorpay_signature,
                }),
              });
              var data = await res.json().catch(function () { return {}; });
              if (!res.ok || !data.verified) {
                throw new Error(data.message || 'Payment verification failed.');
              }

              var amt = (data.payment && data.payment.amount) || cfg.order.amount;
              var cur = (data.payment && data.payment.currency) || cfg.order.currency;

              iconEl.className = 'badge ok';
              iconEl.textContent = '✓';
              titleEl.textContent = 'Payment Successful';
              msgEl.textContent = cfg.returnUrl
                ? 'Payment verified. Redirecting back to Billing...'
                : 'Payment verified successfully.';
              metaEl.textContent = 'Payment ID: ' + data.paymentId + ' | Order ID: ' + data.orderId + ' | Amount: ₹' + (amt / 100);
              metaEl.classList.remove('hidden');

              var successParams = {
                paymentStatus: 'success',
                paymentId: data.paymentId,
                orderId: data.orderId,
                amountPaise: amt,
                currency: cur,
                planId: cfg.planId,
                planName: cfg.planName,
                interval: cfg.interval,
              };

              if (cfg.returnUrl) {
                returnBtn.textContent = 'Return to Billing Now';
                returnBtn.onclick = function () { redirectToReturn(successParams); };
                returnBtn.classList.remove('hidden');
                window.setTimeout(function () { redirectToReturn(successParams); }, 1000);
              }
            } catch (err) {
              showError(err.message || 'Payment completed, but verification failed.');
            }
          },
          modal: {
            ondismiss: function () {
              var redirected = redirectToReturn({
                paymentStatus: 'cancelled',
                planId: cfg.planId,
                planName: cfg.planName,
              });
              if (!redirected) {
                titleEl.textContent = 'Payment Cancelled';
                msgEl.textContent = 'You closed the payment window before completing payment.';
                retryBtn.classList.remove('hidden');
              }
            },
          },
        };

        var rzp = new window.Razorpay(options);
        rzp.on('payment.failed', function (failureResponse) {
          var reason =
            (failureResponse && failureResponse.error && (failureResponse.error.description || failureResponse.error.reason)) ||
            'Payment failed. Please try again.';
          var failedOrderId =
            (failureResponse && failureResponse.error && failureResponse.error.metadata && failureResponse.error.metadata.order_id) ||
            cfg.order.id;
          var failedPaymentId =
            (failureResponse && failureResponse.error && failureResponse.error.metadata && failureResponse.error.metadata.payment_id) ||
            '';

          if (failedPaymentId) {
            fetch('/api/razorpay/public/record-failure', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                orderId: failedOrderId,
                paymentId: failedPaymentId,
                amount: cfg.order.amount,
                currency: cfg.order.currency,
                description: cfg.description,
                errorDescription: reason,
              }),
            }).catch(function () {});
          }

          showError(reason, { orderId: failedOrderId, paymentId: failedPaymentId });
        });

        rzp.open();
      }

      retryBtn.onclick = function () {
        window.location.reload();
      };

      openCheckout();
    })();
  </script>
</body>
</html>`;
}

function renderDirectErrorPage(message, returnUrl = '') {
  const safeMsg = escapeHtml(message);
  const safeHref = returnUrl && isAllowedReturnUrl(returnUrl) ? escapeHtml(returnUrl) : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment Error</title>
  <style>
    body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; font-family:Inter,system-ui,sans-serif; background:#f1f5f9; color:#0f172a; }
    .card { width:100%; max-width:400px; background:#fff; border:1px solid #e2e8f0; border-radius:16px; padding:28px 24px; text-align:center; }
    .err { margin:14px 0; padding:11px 13px; border-radius:10px; background:#fef2f2; color:#dc2626; border:1px solid #fecaca; font-size:13px; }
    a { display:inline-block; margin-top:8px; padding:10px 16px; border-radius:10px; background:#1d4ed8; color:#fff; text-decoration:none; font-size:13px; font-weight:600; }
  </style>
</head>
<body>
  <div class="card">
    <h1 style="margin:0;font-size:19px;">Unable to start payment</h1>
    <div class="err">${safeMsg}</div>
    ${safeHref ? `<a href="${safeHref}">Return to Billing</a>` : ''}
  </div>
</body>
</html>`;
}

async function createOrderRecord({ amount, currency = 'INR', receipt, notes = {} }) {
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount) || numericAmount < 1) {
    const err = new Error('Amount must be a valid number of at least 1.');
    err.statusCode = 400;
    throw err;
  }

  // Razorpay expects amount in the smallest currency unit (paise for INR)
  const amountInSubunits = Math.round(numericAmount * 100);
  const maxAmountInSubunits = 50000000; // ₹5,00,000 test safeguard
  if (amountInSubunits > maxAmountInSubunits) {
    const err = new Error('Amount exceeds the maximum allowed limit (5,00,000).');
    err.statusCode = 400;
    throw err;
  }

  const orderPayload = {
    amount: amountInSubunits,
    currency: String(currency).toUpperCase(),
    receipt:
      receipt || `rcpt_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    notes,
  };

  const order = await razorpay.orders.create(orderPayload);
  return {
    keyId: RAZORPAY_KEY_ID,
    order: {
      id: order.id,
      amount: order.amount,
      currency: order.currency,
      receipt: order.receipt,
      status: order.status,
    },
  };
}

async function verifySignatureAndFetchPayment({
  razorpay_order_id,
  razorpay_payment_id,
  razorpay_signature,
  requireExternalOrder = false,
}) {
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return {
      ok: false,
      status: 400,
      message:
        'Missing razorpay_order_id, razorpay_payment_id, or razorpay_signature.',
    };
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
    return {
      ok: false,
      status: 400,
      message: 'Invalid payment signature. Verification failed.',
    };
  }

  if (requireExternalOrder) {
    let order;
    try {
      order = await razorpay.orders.fetch(razorpay_order_id);
    } catch (orderErr) {
      if (orderErr?.statusCode === 404 || orderErr?.statusCode === 400) {
        return {
          ok: false,
          status: 403,
          message: 'Order does not belong to this checkout flow.',
        };
      }
      throw orderErr;
    }
    if (
      order?.notes?.appSource !== APP_SOURCE ||
      order?.notes?.checkoutMode !== 'external'
    ) {
      return {
        ok: false,
        status: 403,
        message: 'Order does not belong to this checkout flow.',
      };
    }
  }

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

  return {
    ok: true,
    paymentId: razorpay_payment_id,
    orderId: razorpay_order_id,
    payment: savedPayment,
  };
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

async function listTenantPlanPayments({ tenantId }) {
  const BATCH_SIZE = 100;
  const MAX_PAGES = 10;
  const paymentsById = new Map();
  let orderSkip = 0;

  for (let page = 0; page < MAX_PAGES; page += 1) {
    const batch = await razorpay.orders.all({
      count: BATCH_SIZE,
      skip: orderSkip,
      'expand[]': 'payments',
    });

    const orders = Array.isArray(batch?.items) ? batch.items : [];
    for (const order of orders) {
      if (order?.notes?.appSource !== APP_SOURCE) continue;
      if (order?.notes?.checkoutMode !== 'external') continue;
      if (String(order?.notes?.tenantId || '').trim() !== tenantId) continue;

      const orderPayments = Array.isArray(order?.payments?.items)
        ? order.payments.items
        : [];
      for (const payment of orderPayments) {
        if (!payment?.id || paymentsById.has(payment.id)) continue;
        paymentsById.set(payment.id, {
          id: payment.id,
          orderId: order.id,
          amount: Number(payment.amount ?? order.amount ?? 0),
          currency: payment.currency || order.currency || 'INR',
          status: payment.status || 'captured',
          method: payment.method || 'N/A',
          planId: order?.notes?.planId || '',
          planName: order?.notes?.planName || '',
          interval: order?.notes?.interval || '',
          description: order?.notes?.description || payment.description || '',
          errorDescription: payment.error_description || '',
          verified:
            payment.status === 'captured' || payment.status === 'authorized',
          createdAt:
            payment.created_at ||
            order.created_at ||
            Math.floor(Date.now() / 1000),
        });
      }
    }

    if (orders.length < BATCH_SIZE) {
      break;
    }
    orderSkip += orders.length;
  }

  return Array.from(paymentsById.values()).sort(
    (a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0)
  );
}

function requireInternalKey(req, res, next) {
  if (!INTERNAL_API_KEY) {
    return res.status(503).json({
      success: false,
      message: 'INTERNAL_API_KEY is not configured on the payment server.',
    });
  }
  const provided = String(req.headers['x-internal-key'] || '').trim();
  if (!provided) {
    return res.status(401).json({
      success: false,
      message: 'Missing internal API key.',
    });
  }
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(INTERNAL_API_KEY, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({
      success: false,
      message: 'Invalid internal API key.',
    });
  }
  return next();
}

async function listExternalPayments({
  tenantId = '',
  status = '',
  search = '',
  count = 100,
  skip = 0,
} = {}) {
  const BATCH_SIZE = 100;
  const MAX_PAGES = 10;
  const paymentsById = new Map();
  let orderSkip = 0;
  let truncated = false;
  const normalizedTenantId = String(tenantId || '').trim();
  const normalizedStatus = String(status || '').trim().toLowerCase();
  const normalizedSearch = String(search || '').trim().toLowerCase();

  for (let page = 0; page < MAX_PAGES; page += 1) {
    const batch = await razorpay.orders.all({
      count: BATCH_SIZE,
      skip: orderSkip,
      'expand[]': 'payments',
    });

    const orders = Array.isArray(batch?.items) ? batch.items : [];
    for (const order of orders) {
      if (order?.notes?.appSource !== APP_SOURCE) continue;
      const orderTenantId = String(order?.notes?.tenantId || '').trim();
      if (normalizedTenantId && orderTenantId !== normalizedTenantId) continue;

      const orderPayments = Array.isArray(order?.payments?.items)
        ? order.payments.items
        : [];
      for (const payment of orderPayments) {
        if (!payment?.id || paymentsById.has(payment.id)) continue;
        const item = {
          id: payment.id,
          orderId: order.id,
          amount: Number(payment.amount ?? order.amount ?? 0),
          currency: payment.currency || order.currency || 'INR',
          status: payment.status || 'captured',
          method: payment.method || 'N/A',
          planId: order?.notes?.planId || '',
          planName: order?.notes?.planName || '',
          interval: order?.notes?.interval || '',
          tenantId: orderTenantId,
          tenantName: order?.notes?.tenantName || '',
          customerName: order?.notes?.customerName || '',
          customerEmail: order?.notes?.customerEmail || payment.email || '',
          customerPhone: order?.notes?.customerPhone || payment.contact || '',
          description: order?.notes?.description || payment.description || '',
          checkoutMode: order?.notes?.checkoutMode || 'admin',
          errorDescription: payment.error_description || '',
          verified:
            payment.status === 'captured' || payment.status === 'authorized',
          createdAt:
            payment.created_at ||
            order.created_at ||
            Math.floor(Date.now() / 1000),
        };
        paymentsById.set(payment.id, item);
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

  let items = Array.from(paymentsById.values()).sort(
    (a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0)
  );

  if (normalizedStatus && normalizedStatus !== 'all') {
    items = items.filter((item) => {
      const s = String(item.status || '').toLowerCase();
      if (normalizedStatus === 'paid') return s === 'captured' || s === 'paid';
      return s === normalizedStatus;
    });
  }

  if (normalizedSearch) {
    items = items.filter((item) => {
      const haystack = [
        item.id,
        item.orderId,
        item.tenantName,
        item.customerName,
        item.customerEmail,
        item.customerPhone,
        item.planName,
        item.description,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(normalizedSearch);
    });
  }

  const total = items.length;
  const pageItems = items.slice(skip, skip + count);

  return {
    total,
    items: pageItems,
    hasMore: skip + pageItems.length < total || truncated,
    summary: buildPaymentSummary(items),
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

// Direct browser GET endpoint: creates an order from URL query params (?amount=...) and opens Razorpay immediately
app.get('/api/razorpay/create-order', async (req, res) => {
  const {
    amount,
    currency = 'INR',
    description = '',
    planId = '',
    planName = '',
    interval = '',
    tenantId = '',
    tenantName = '',
    name = '',
    customerName = '',
    email = '',
    customerEmail = '',
    phone = '',
    customerPhone = '',
    gstNumber = '',
    companyAddress = '',
    returnUrl = '',
  } = req.query || {};

  const safeReturnUrl = typeof returnUrl === 'string' ? returnUrl.trim() : '';
  if (safeReturnUrl && !isAllowedReturnUrl(safeReturnUrl)) {
    return res
      .status(400)
      .type('html')
      .send(renderDirectErrorPage('Return URL is not allowed.'));
  }

  try {
    const resolvedName = sanitizeNoteValue(name || customerName, 100);
    const resolvedEmail = sanitizeNoteValue(email || customerEmail, 120);
    const resolvedPhone = sanitizeNoteValue(phone || customerPhone, 30);
    const resolvedPlanName = sanitizeNoteValue(planName, 80);
    const resolvedDescription = sanitizeNoteValue(
      description ||
        (resolvedPlanName
          ? `${resolvedPlanName} plan payment`
          : 'Insuraa Subscription Payment')
    );

    const notes = {
      appSource: APP_SOURCE,
      checkoutMode: 'external',
      description: resolvedDescription,
      planId: sanitizeNoteValue(planId, 80),
      planName: resolvedPlanName,
      interval: sanitizeNoteValue(interval, 20),
      tenantId: sanitizeNoteValue(tenantId, 80),
      tenantName: sanitizeNoteValue(tenantName, 100),
      customerName: resolvedName,
      customerEmail: resolvedEmail,
      customerPhone: resolvedPhone,
      returnUrl: sanitizeNoteValue(safeReturnUrl, 240),
    };
    const resolvedGst = sanitizeNoteValue(gstNumber, 30);
    const resolvedAddress = sanitizeNoteValue(companyAddress, 250);
    if (resolvedGst) notes.gstNumber = resolvedGst;
    if (resolvedAddress) notes.companyAddress = resolvedAddress;

    const result = await createOrderRecord({
      amount,
      currency,
      notes,
    });

    return res
      .status(200)
      .type('html')
      .send(
        renderDirectRazorpayPage({
          keyId: result.keyId,
          order: result.order,
          description: resolvedDescription,
          planId: notes.planId,
          planName: resolvedPlanName,
          interval: notes.interval,
          tenantId: notes.tenantId,
          tenantName: notes.tenantName,
          customerName: resolvedName,
          customerEmail: resolvedEmail,
          customerPhone: resolvedPhone,
          returnUrl: safeReturnUrl,
        })
      );
  } catch (error) {
    console.error('Direct create order error:', error?.error || error);
    const statusCode = error?.statusCode || 500;
    const message =
      error?.error?.description ||
      error?.message ||
      'Unable to create Razorpay order.';
    return res
      .status(statusCode)
      .type('html')
      .send(renderDirectErrorPage(message, safeReturnUrl));
  }
});

app.get('/api/razorpay/public/tenant-payments', async (req, res) => {
  try {
    const rawTenantId = req.query?.tenantId;
    const tenantId = typeof rawTenantId === 'string' ? rawTenantId.trim() : '';

    if (!/^[a-zA-Z0-9_-]{4,80}$/.test(tenantId)) {
      return res.status(400).json({
        success: false,
        message: 'A valid tenantId is required.',
      });
    }

    const items = await listTenantPlanPayments({ tenantId });
    return res.json({
      success: true,
      total: items.length,
      items,
    });
  } catch (error) {
    console.error('List tenant plan payments error:', error?.error || error);
    const statusCode = error?.statusCode || 500;
    return res.status(statusCode).json({
      success: false,
      message:
        error?.error?.description ||
        error?.message ||
        'Unable to load purchased plans.',
    });
  }
});

// Public hosted checkout endpoints (used when redirected from Insuraa Lite /billing)
app.post('/api/razorpay/public/create-order', async (req, res) => {
  try {
    const {
      amount,
      currency = 'INR',
      description = '',
      planId = '',
      planName = '',
      interval = '',
      tenantId = '',
      tenantName = '',
      customerName = '',
      customerEmail = '',
      customerPhone = '',
      returnUrl = '',
    } = req.body || {};

    if (returnUrl && !isAllowedReturnUrl(returnUrl)) {
      return res.status(400).json({
        success: false,
        message: 'Return URL is not allowed.',
      });
    }

    const notes = {
      appSource: APP_SOURCE,
      checkoutMode: 'external',
      description: sanitizeNoteValue(
        description || (planName ? `${planName} plan payment` : 'Insuraa Subscription Payment')
      ),
      planId: sanitizeNoteValue(planId, 80),
      planName: sanitizeNoteValue(planName, 80),
      interval: sanitizeNoteValue(interval, 20),
      tenantId: sanitizeNoteValue(tenantId, 80),
      tenantName: sanitizeNoteValue(tenantName, 100),
      customerName: sanitizeNoteValue(customerName, 100),
      customerEmail: sanitizeNoteValue(customerEmail, 120),
      customerPhone: sanitizeNoteValue(customerPhone, 30),
      returnUrl: sanitizeNoteValue(returnUrl, 240),
    };

    const result = await createOrderRecord({
      amount,
      currency,
      notes,
    });

    return res.status(201).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error('Public create order error:', error?.error || error);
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

app.post('/api/razorpay/public/verify-payment', async (req, res) => {
  try {
    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
    } = req.body || {};

    const result = await verifySignatureAndFetchPayment({
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
      requireExternalOrder: true,
    });

    if (!result.ok) {
      return res.status(result.status).json({
        success: false,
        verified: false,
        message: result.message,
      });
    }

    return res.json({
      success: true,
      verified: true,
      message: 'Payment verified successfully.',
      paymentId: result.paymentId,
      orderId: result.orderId,
      payment: result.payment,
    });
  } catch (error) {
    console.error('Public verify payment error:', error);
    return res.status(500).json({
      success: false,
      verified: false,
      message: 'Server error while verifying payment.',
    });
  }
});

app.post('/api/razorpay/public/record-failure', async (req, res) => {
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

    let order;
    try {
      order = await razorpay.orders.fetch(orderId);
    } catch (orderErr) {
      if (orderErr?.statusCode === 404 || orderErr?.statusCode === 400) {
        return res.status(403).json({
          success: false,
          message: 'Order does not belong to this checkout flow.',
        });
      }
      throw orderErr;
    }

    if (
      order?.notes?.appSource !== APP_SOURCE ||
      order?.notes?.checkoutMode !== 'external'
    ) {
      return res.status(403).json({
        success: false,
        message: 'Order does not belong to this checkout flow.',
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
    console.error('Public record failure error:', error);
    return res.status(500).json({
      success: false,
      message: 'Unable to record failed payment.',
    });
  }
});

// Step 1: Create a Razorpay order (Admin)
app.post('/api/razorpay/create-order', requireAuth, async (req, res) => {
  try {
    const {
      amount,
      currency = 'INR',
      receipt,
      notes = {},
    } = req.body || {};

    const safeNotes = typeof notes === 'object' && notes !== null ? notes : {};
    const result = await createOrderRecord({
      amount,
      currency,
      receipt,
      notes: {
        ...safeNotes,
        appSource: APP_SOURCE,
      },
    });

    return res.status(201).json({
      success: true,
      ...result,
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

// Step 2: Verify payment signature after Razorpay Checkout succeeds (Admin)
app.post('/api/razorpay/verify-payment', requireAuth, async (req, res) => {
  try {
    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
    } = req.body || {};

    const result = await verifySignatureAndFetchPayment({
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
    });

    if (!result.ok) {
      return res.status(result.status).json({
        success: false,
        verified: false,
        message: result.message,
      });
    }

    return res.json({
      success: true,
      verified: true,
      message: 'Payment verified successfully.',
      paymentId: result.paymentId,
      orderId: result.orderId,
      payment: result.payment,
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

// Internal server-to-server endpoint for Insuraa Super Admin panel
app.get('/api/razorpay/internal/payments', requireInternalKey, async (req, res) => {
  try {
    const tenantId = typeof req.query?.tenantId === 'string' ? req.query.tenantId.trim() : '';
    const status = typeof req.query?.status === 'string' ? req.query.status.trim() : '';
    const search = typeof req.query?.search === 'string' ? req.query.search.trim() : '';
    const rawCount = Number(req.query?.count);
    const rawSkip = Number(req.query?.skip);
    const count = Number.isFinite(rawCount)
      ? Math.min(Math.max(Math.trunc(rawCount), 1), 500)
      : 200;
    const skip = Number.isFinite(rawSkip) ? Math.max(Math.trunc(rawSkip), 0) : 0;

    const result = await listExternalPayments({ tenantId, status, search, count, skip });
    return res.json({
      success: true,
      count: result.items.length,
      total: result.total,
      items: result.items,
      hasMore: result.hasMore,
      summary: result.summary,
    });
  } catch (error) {
    console.error('Internal list payments error:', error?.error || error);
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
