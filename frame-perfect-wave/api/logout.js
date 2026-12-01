'use strict';
const S = require('../lib/server');

module.exports = S.route(['POST'], async (req, res) => {
  S.clearSession(req, res);
  return { ok: true };
});
