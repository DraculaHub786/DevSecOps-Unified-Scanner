const crypto = require('crypto');
exports.hash = (pw) => crypto.createHash('md5').update(pw).digest('hex');
