const crypto = require('crypto');
const etag = (buf) => crypto.createHash('sha1').update(buf).digest('hex');
