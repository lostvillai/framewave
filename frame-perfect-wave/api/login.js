'use strict';
const S = require('../lib/server');

module.exports = S.route(['POST'], async (req, res) => {
  const body = S.readBody(req);
  const bad = new S.HttpError(401, 'Invalid username or password');
  if (typeof body.username !== 'string' || typeof body.password !== 'string' || body.password.length > 72) throw bad;
  const key = body.username.toLowerCase().slice(0, 20);
  await S.rateLimit('rl:login:ip:' + S.clientIp(req), 30, 600);
  await S.rateLimit('rl:login:u:' + key, 10, 600);
  const raw = await S.redis(['GET', 'user:' + key]);
  const rec = raw ? JSON.parse(raw) : null;
  /* always hash-compare (dummy when the user is missing) so timing doesn't reveal which usernames exist */
  const ok = await S.checkPassword(body.password, rec ? rec.pw : null);
  if (!rec || !ok) throw bad;
  S.setSession(req, res, key, rec.name);
  return { user: rec.name };
});
