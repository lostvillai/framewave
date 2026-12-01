'use strict';
const S = require('../lib/server');

module.exports = S.route(['POST'], async (req, res) => {
  const body = S.readBody(req);
  const name = S.cleanUsername(body.username);
  const pw = S.cleanPassword(body.password);
  const key = name.toLowerCase();
  await S.rateLimit('rl:reg:' + S.clientIp(req), 8, 3600);
  const rec = JSON.stringify({ name, pw: await S.hashPassword(pw), created: Date.now() });
  const ok = await S.redis(['SET', 'user:' + key, rec, 'NX']); /* NX: atomic, no duplicate usernames */
  if (ok !== 'OK') throw new S.HttpError(409, 'That username is taken');
  S.setSession(req, res, key, name);
  return { user: name };
});
