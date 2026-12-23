const https = require('https');
const agent = new https.Agent({ rejectUnauthorized: true });
module.exports = (url) => https.get(url, { agent });
