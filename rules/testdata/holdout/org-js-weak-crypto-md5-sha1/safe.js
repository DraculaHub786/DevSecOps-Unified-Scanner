const crypto = require('crypto');
const etag = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
