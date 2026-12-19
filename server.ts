import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import {
  createUser,
  db,
  findUserByEmail,
  findUserById,
  getOrderForUser,
  getProductById,
  getProductBySlug,
  listOrdersForUser,
  listProducts,
} from './src/db/database.ts';
import type { OrderItem } from './src/types.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const FREE_SHIPPING_THRESHOLD_CENTS = 25000;
const STANDARD_SHIPPING_CENTS = 1800;

interface AuthPayload {
  userId: number;
  email: string;
  name: string;
  exp: number;
}

interface AuthenticatedRequest extends Request {
  authUser?: AuthPayload;
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuffer = Buffer.from(keyHex, 'hex');
  const derivedBuffer = crypto.scryptSync(password, salt, 64);
  if (keyBuffer.length !== derivedBuffer.length) return false;
  return crypto.timingSafeEqual(keyBuffer, derivedBuffer);
}

function signToken(payload: AuthPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyToken(token: string): AuthPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as AuthPayload;
    if (!parsed || typeof parsed.userId !== 'number' || typeof parsed.exp !== 'number') {
      return null;
    }
    if (Date.now() > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Your session has expired. Please sign in again.' });
    return;
  }
  const user = findUserById(payload.userId);
  if (!user) {
    res.status(401).json({ error: 'Account not found. Please sign in again.' });
    return;
  }
  req.authUser = {
    userId: user.id,
    email: user.email,
    name: user.name,
    exp: payload.exp,
  };
  next();
}

function isValidEmail(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  return trimmed.length >= 5 && trimmed.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));

app.get('/api/health', (_req: Request, res: Response) => {
  res.json({ ok: true });
});

app.get('/api/products', (req: Request, res: Response) => {
  const category = typeof req.query.category === 'string' ? req.query.category : undefined;
  const search = typeof req.query.q === 'string' ? req.query.q : undefined;
  const products = listProducts(category, search);
  res.json({ products });
});

app.get('/api/products/:slug', (req: Request, res: Response) => {
  const slug = String(req.params.slug || '').trim();
  if (!slug || slug.length > 120) {
    res.status(400).json({ error: 'Invalid product identifier.' });
    return;
  }
  const product = getProductBySlug(slug);
  if (!product) {
    res.status(404).json({ error: 'Product not found.' });
    return;
  }
  res.json({ product });
});

app.post('/api/auth/register', (req: Request, res: Response) => {
  const body = req.body as Record<string, unknown>;
  const name = typeof body?.name === 'string' ? body.name.trim() : '';
  const email = body?.email;
  const password = typeof body?.password === 'string' ? body.password : '';

  if (name.length < 2 || name.length > 80) {
    res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (password.length < 6 || password.length > 128) {
    res.status(400).json({ error: 'Password must be at least 6 characters.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const existing = findUserByEmail(normalizedEmail);
  if (existing) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const user = createUser(name, normalizedEmail, hashPassword(password));
  const token = signToken({
    userId: user.id,
    email: user.email,
    name: user.name,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
  });

  res.status(201).json({ token, user });
});

app.post('/api/auth/login', (req: Request, res: Response) => {
  const body = req.body as Record<string, unknown>;
  const email = body?.email;
  const password = typeof body?.password === 'string' ? body.password : '';

  if (!isValidEmail(email) || password.length === 0 || password.length > 128) {
    res.status(400).json({ error: 'Please provide your email and password.' });
    return;
  }

  const existing = findUserByEmail(email.trim().toLowerCase());
  if (!existing || !verifyPassword(password, existing.password_hash)) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const user = {
    id: existing.id,
    name: existing.name,
    email: existing.email,
    createdAt: existing.created_at,
  };
  const token = signToken({
    userId: user.id,
    email: user.email,
    name: user.name,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
  });

  res.json({ token, user });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = findUserById(req.authUser!.userId);
  if (!user) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  res.json({ user });
});

app.get('/api/orders', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const orders = listOrdersForUser(req.authUser!.userId);
  res.json({ orders });
});

app.get('/api/orders/:orderNumber', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const orderNumber = String(req.params.orderNumber || '').trim();
  const order = getOrderForUser(orderNumber, req.authUser!.userId);
  if (!order) {
    res.status(404).json({ error: 'Order not found.' });
    return;
  }
  res.json({ order });
});

app.post('/api/orders', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const body = req.body as Record<string, unknown>;
  const shippingName = typeof body?.shippingName === 'string' ? body.shippingName.trim() : '';
  const shippingPhone = typeof body?.shippingPhone === 'string' ? body.shippingPhone.trim() : '';
  const shippingAddress = typeof body?.shippingAddress === 'string' ? body.shippingAddress.trim() : '';
  const shippingCity = typeof body?.shippingCity === 'string' ? body.shippingCity.trim() : '';
  const shippingPostal = typeof body?.shippingPostal === 'string' ? body.shippingPostal.trim() : '';
  const paymentMethod = body?.paymentMethod === 'cod' ? 'cod' : body?.paymentMethod === 'card' ? 'card' : null;
  const rawItems = Array.isArray(body?.items) ? body.items : [];

  if (shippingName.length < 2 || shippingName.length > 100) {
    res.status(400).json({ error: 'Please provide a recipient full name.' });
    return;
  }
  if (shippingPhone.length < 6 || shippingPhone.length > 30) {
    res.status(400).json({ error: 'Please provide a valid contact phone number.' });
    return;
  }
  if (shippingAddress.length < 5 || shippingAddress.length > 200) {
    res.status(400).json({ error: 'Please provide a complete street address.' });
    return;
  }
  if (shippingCity.length < 2 || shippingCity.length > 80) {
    res.status(400).json({ error: 'Please provide a valid city.' });
    return;
  }
  if (shippingPostal.length < 3 || shippingPostal.length > 20) {
    res.status(400).json({ error: 'Please provide a valid postal code.' });
    return;
  }
  if (!paymentMethod) {
    res.status(400).json({ error: 'Please choose a valid payment method.' });
    return;
  }
  if (rawItems.length === 0 || rawItems.length > 25) {
    res.status(400).json({ error: 'Your shopping bag must contain between 1 and 25 line items.' });
    return;
  }

  const normalizedItems: { productId: number; variant: string; quantity: number }[] = [];
  for (const entry of rawItems) {
    if (!entry || typeof entry !== 'object') {
      res.status(400).json({ error: 'Malformed cart item payload.' });
      return;
    }
    const item = entry as Record<string, unknown>;
    const productId = Number(item.productId);
    const quantity = Number(item.quantity);
    const variant = typeof item.variant === 'string' ? item.variant.trim() : '';

    if (!Number.isInteger(productId) || productId <= 0) {
      res.status(400).json({ error: 'Invalid product ID in cart.' });
      return;
    }
    if (!Number.isInteger(quantity) || quantity <= 0 || quantity > 20) {
      res.status(400).json({ error: 'Item quantities must be between 1 and 20.' });
      return;
    }
    if (variant.length === 0 || variant.length > 80) {
      res.status(400).json({ error: 'Please choose a valid finish or variant.' });
      return;
    }
    normalizedItems.push({ productId, variant, quantity });
  }

  try {
    db.exec('BEGIN IMMEDIATE');

    let subtotalCents = 0;
    const preparedItems: Omit<OrderItem, 'id'>[] = [];

    for (const line of normalizedItems) {
      const product = getProductById(line.productId);
      if (!product) {
        throw new Error(`PRODUCT_NOT_FOUND:${line.productId}`);
      }
      if (!product.variants.includes(line.variant)) {
        throw new Error(`INVALID_VARIANT:${product.name}`);
      }
      if (product.stock < line.quantity) {
        throw new Error(`INSUFFICIENT_STOCK:${product.name}:${product.stock}`);
      }

      db.prepare('UPDATE products SET stock = stock - ? WHERE id = ?').run(line.quantity, product.id);
      subtotalCents += product.priceCents * line.quantity;
      preparedItems.push({
        productId: product.id,
        productName: product.name,
        sku: product.sku,
        variant: line.variant,
        unitPriceCents: product.priceCents,
        quantity: line.quantity,
        imageUrl: product.imageUrl,
      });
    }

    const shippingCents = subtotalCents >= FREE_SHIPPING_THRESHOLD_CENTS ? 0 : STANDARD_SHIPPING_CENTS;
    const totalCents = subtotalCents + shippingCents;
    const createdAt = new Date().toISOString();
    const orderSuffix = crypto.randomBytes(2).toString('hex').toUpperCase();
    const orderNumber = `ARB-${Date.now().toString().slice(-4)}${orderSuffix}`;
    const status = paymentMethod === 'cod' ? 'Confirmed — Cash on Delivery' : 'Confirmed — Preparing Shipment';

    const orderInsert = db
      .prepare(
        `INSERT INTO orders (
          order_number, user_id, status, subtotal_cents, shipping_cents, total_cents,
          shipping_name, shipping_phone, shipping_address, shipping_city, shipping_postal,
          payment_method, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        orderNumber,
        req.authUser!.userId,
        status,
        subtotalCents,
        shippingCents,
        totalCents,
        shippingName,
        shippingPhone,
        shippingAddress,
        shippingCity,
        shippingPostal,
        paymentMethod,
        createdAt
      );

    const orderId = Number(orderInsert.lastInsertRowid);
    const itemInsert = db.prepare(
      `INSERT INTO order_items (
        order_id, product_id, product_name, sku, variant, unit_price_cents, quantity, image_url
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );

    for (const item of preparedItems) {
      itemInsert.run(
        orderId,
        item.productId,
        item.productName,
        item.sku,
        item.variant,
        item.unitPriceCents,
        item.quantity,
        item.imageUrl
      );
    }

    db.exec('COMMIT');

    const createdOrder = getOrderForUser(orderNumber, req.authUser!.userId);
    res.status(201).json({ order: createdOrder });
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback errors if no transaction is active
    }
    const message = err instanceof Error ? err.message : 'Unable to place order.';
    if (message.startsWith('PRODUCT_NOT_FOUND:')) {
      res.status(404).json({ error: 'One of the products in your bag is no longer available.' });
      return;
    }
    if (message.startsWith('INVALID_VARIANT:')) {
      res.status(400).json({ error: 'Selected variant is unavailable for one of the items.' });
      return;
    }
    if (message.startsWith('INSUFFICIENT_STOCK:')) {
      const [, name, remaining] = message.split(':');
      res.status(409).json({ error: `Only ${remaining} unit(s) remaining for ${name}.` });
      return;
    }
    console.error('Order creation error:', err);
    res.status(500).json({ error: 'Could not process your order. Please try again.' });
  }
});

async function startServer(): Promise<void> {
  const isProduction = process.env.NODE_ENV === 'production';

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Ariba Studio server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
