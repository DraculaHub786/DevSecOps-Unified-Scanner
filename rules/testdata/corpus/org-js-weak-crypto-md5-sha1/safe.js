const crypto = require('crypto');
exports.hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
