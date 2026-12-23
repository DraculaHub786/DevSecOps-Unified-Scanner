const { randomInt } = require('crypto');
function otp() { return randomInt(100000, 1000000); }
