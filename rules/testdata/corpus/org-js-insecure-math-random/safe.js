const crypto = require('crypto');
exports.sessionId = () => crypto.randomBytes(16).toString('hex');
