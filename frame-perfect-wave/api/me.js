'use strict';
const S = require('../lib/server');

module.exports = S.route(['GET'], async (req) => {
  const s = S.getSession(req);
  return { user: s ? s.n : null };
});
