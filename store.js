const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, 'data');
const STORE_FILE = path.join(DATA_DIR, 'payments.json');

const DEFAULT_STORE = {
  orders: [],
  payments: [],
};

function ensureStoreFile() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(STORE_FILE)) {
    fs.writeFileSync(STORE_FILE, JSON.stringify(DEFAULT_STORE, null, 2), 'utf8');
  }
}

function readStore() {
  ensureStoreFile();
  try {
    const raw = fs.readFileSync(STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      orders: Array.isArray(parsed?.orders) ? parsed.orders : [],
      payments: Array.isArray(parsed?.payments) ? parsed.payments : [],
    };
  } catch (err) {
    console.warn('Could not read payments store, resetting structure:', err.message);
    return { orders: [], payments: [] };
  }
}

function writeStore(store) {
  ensureStoreFile();
  const tempFile = `${STORE_FILE}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tempFile, STORE_FILE);
}

function recordOrder(order) {
  if (!order?.id) return;
  const store = readStore();
  if (!store.orders.some((item) => item.id === order.id)) {
    store.orders.unshift({
      id: order.id,
      amount: order.amount,
      currency: order.currency || 'INR',
      receipt: order.receipt || '',
      description: order.description || '',
      createdAt: Math.floor(Date.now() / 1000),
    });
    writeStore(store);
  }
}

function hasOrder(orderId) {
  if (!orderId) return false;
  const store = readStore();
  return store.orders.some((item) => item.id === orderId);
}

function upsertPayment(payment) {
  if (!payment?.id) return null;
  const store = readStore();
  const normalized = {
    id: payment.id,
    orderId: payment.orderId || '',
    amount: Number(payment.amount || 0),
    currency: payment.currency || 'INR',
    status: payment.status || 'captured',
    method: payment.method || 'N/A',
    email: payment.email || '',
    contact: payment.contact || '',
    description: payment.description || '',
    errorDescription: payment.errorDescription || '',
    verified: Boolean(payment.verified),
    createdAt: payment.createdAt || Math.floor(Date.now() / 1000),
  };

  const existingIndex = store.payments.findIndex((item) => item.id === normalized.id);
  if (existingIndex >= 0) {
    store.payments[existingIndex] = {
      ...store.payments[existingIndex],
      ...normalized,
    };
  } else {
    store.payments.unshift(normalized);
  }

  store.payments.sort((a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0));
  writeStore(store);
  return normalized;
}

function listPayments({ count = 50, skip = 0 } = {}) {
  const store = readStore();
  const sorted = [...store.payments].sort(
    (a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0)
  );
  const items = sorted.slice(skip, skip + count);
  return {
    total: sorted.length,
    items,
    hasMore: skip + items.length < sorted.length,
  };
}

module.exports = {
  recordOrder,
  hasOrder,
  upsertPayment,
  listPayments,
};
