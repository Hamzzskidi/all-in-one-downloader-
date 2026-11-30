const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { kv } = require('@vercel/kv');

const JWT_SECRET = process.env.JWT_SECRET || 'rahasia-vercel-hamzz-123';
const ADMIN_EMAIL = 'admin@hamzz.id';
const ADMIN_PASS = 'admin123';
const DAILY_LIMIT = 10;

const today = () => new Date().toISOString().slice(0, 10);

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const url = req.url.split('?')[0].replace('/api/', '');
  const body = req.body || {};

  try {
    // REGISTER
    if (url === 'register' && req.method === 'POST') {
      const { name, email, password } = body;
      if (!name || name.length < 2 || !email || !password || password.length < 6) {
        return res.status(400).json({ ok: false, message: 'Data tidak valid' });
      }
      const userKey = `user:${email.toLowerCase()}`;
      if (await kv.get(userKey)) return res.status(409).json({ ok: false, message: 'Email sudah terdaftar' });

      const newUser = {
        id: Date.now().toString(), name: name.trim(), email: email.toLowerCase().trim(),
        password: bcrypt.hashSync(password, 10), is_admin: email.toLowerCase() === ADMIN_EMAIL, created_at: Date.now()
      };
      await kv.set(userKey, newUser);
      await kv.sadd('all_users', email.toLowerCase());

      const { password: _, ...safeUser } = newUser;
      const token = jwt.sign({ id: safeUser.id, email: safeUser.email }, JWT_SECRET);
      return res.status(200).json({ ok: true, token, user: safeUser });
    }

    // LOGIN
    if (url === 'login' && req.method === 'POST') {
      const { email, password } = body;
      const user = await kv.get(`user:${email.toLowerCase()}`);
      if (!user) return res.status(401).json({ ok: false, message: 'Email belum terdaftar' });
      if (!bcrypt.compareSync(password, user.password)) return res.status(401).json({ ok: false, message: 'Password salah' });
      
      const { password: _, ...safeUser } = user;
      const token = jwt.sign({ id: safeUser.id, email: safeUser.email }, JWT_SECRET);
      return res.status(200).json({ ok: true, token, user: safeUser });
    }

    // AUTH MIDDLEWARE
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) return res.status(401).json({ ok: false, message: 'Token tidak ada' });
    
    let decoded;
    try { decoded = jwt.verify(authHeader.split(' ')[1], JWT_SECRET); } 
    catch(e) { return res.status(401).json({ ok: false, message: 'Token invalid' }); }

    const me = await kv.get(`user:${decoded.email}`);
    if (!me) return res.status(401).json({ ok: false, message: 'User tidak ditemukan' });
    const { password: _, ...safeMe } = me;

    const quotaKey = `quota:${me.email}:${today()}`;
    const used = await kv.get(quotaKey) || 0;

    // GET ME
    if (url === 'me' && req.method === 'GET') {
      return res.status(200).json({ ok: true, user: safeMe, quota: { used, limit: me.is_admin ? null : DAILY_LIMIT, remaining: me.is_admin ? null : Math.max(0, DAILY_LIMIT - used) } });
    }

    // HISTORY
    if (url === 'downloads' && req.method === 'GET') {
      const list = await kv.lrange(`dl:${me.email}`, 0, 49) || [];
      return res.status(200).json({ ok: true, downloads: list });
    }

    // POST DOWNLOAD
    if (url === 'downloads' && req.method === 'POST') {
      if (!me.is_admin && used >= DAILY_LIMIT) return res.status(429).json({ ok: false, message: 'Kuota habis' });
      
      const newDl = { ...body, id: Date.now().toString(), created_at: Date.now() };
      await kv.lpush(`dl:${me.email}`, newDl);
      await kv.incr(quotaKey);
      
      return res.status(200).json({ ok: true, id: newDl.id, quota: { used: used + 1, limit: me.is_admin ? null : DAILY_LIMIT, remaining: me.is_admin ? null : Math.max(0, DAILY_LIMIT - (used + 1)) } });
    }

    // CLEAR HISTORY
    if (url === 'downloads' && req.method === 'DELETE') {
      await kv.del(`dl:${me.email}`);
      return res.status(200).json({ ok: true });
    }

    // STATS
    if (url === 'stats' && req.method === 'GET') {
      const list = await kv.lrange(`dl:${me.email}`, 0, -1) || [];
      const platforms = new Set(list.map(x => x.platform));
      const days = Math.max(1, Math.floor((Date.now() - me.created_at) / 86400000));
      return res.status(200).json({ ok: true, stats: { downloads: list.length, platforms: platforms.size, days, quota: { used, limit: me.is_admin ? null : DAILY_LIMIT, remaining: me.is_admin ? null : Math.max(0, DAILY_LIMIT - used) } } });
    }

    // ADMIN ONLY
    if (!me.is_admin) return res.status(403).json({ ok: false, message: 'Akses ditolak' });

    if (url === 'admin/users' && req.method === 'GET') {
      const emails = await kv.smembers('all_users') || [];
      const users = [];
      for (const em of emails) {
        const u = await kv.get(`user:${em}`);
        if (u) {
          const { password, ...safe } = u;
          const dlCount = await kv.llen(`dl:${em}`);
          const qUsed = await kv.get(`quota:${em}:${today()}`) || 0;
          users.push({ ...safe, total_downloads: dlCount, quota_today: { used: qUsed, limit: u.is_admin ? null : DAILY_LIMIT, remaining: u.is_admin ? null : Math.max(0, DAILY_LIMIT - qUsed) } });
        }
      }
      return res.status(200).json({ ok: true, users });
    }

    return res.status(404).json({ ok: false, message: 'Endpoint tidak ditemukan' });
  } catch (error) {
    return res.status(500).json({ ok: false, message: error.message });
  }
};