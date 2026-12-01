'use strict';
const S = require('../lib/server');

/* GET loads the signed-in player's save. POST/PUT stores it, merging on the server so a stale
   device can never lower a best time or un-clear a challenge (settings: last write wins). */
module.exports = S.route(['GET', 'POST', 'PUT'], async (req) => {
  const s = S.requireSession(req);
  const rkey = 'save:' + s.u;
  const cur = S.sanitizeSave(JSON.parse((await S.redis(['GET', rkey])) || 'null'));
  if (req.method === 'GET') return { save: cur };

  const inc = S.sanitizeSave(S.readBody(req));
  const next = { v: 1, bests: { ...cur.bests }, cleared: { ...cur.cleared, ...inc.cleared }, settings: Object.keys(inc.settings).length ? inc.settings : cur.settings };
  Object.keys(inc.bests).forEach((k) => { next.bests[k] = Math.max(next.bests[k] || 0, inc.bests[k]); });
  next.t = Date.now();
  const json = JSON.stringify(next);
  if (json.length > 20000) throw new S.HttpError(413, 'Save too large');
  await S.redis(['SET', rkey, json]);
  return { save: next };
});
