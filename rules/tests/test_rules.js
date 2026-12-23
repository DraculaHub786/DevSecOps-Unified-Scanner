const fs = require('fs');
const path = require('path');
const child_process = require('child_process');
const crypto = require('crypto');
// ruleid: org-hardcoded-credential-camelcase
const DBPassword = "SuperSecretPassword123!";
const axios = require('axios');
const cors = require('cors');

function testJS(req, res, db, input) {
  // ruleid: org-js-sql-injection-concat, org-js-sql-injection-direct
  db.query("SELECT * FROM users WHERE id = " + req.params.id);

  const query = "SELECT * FROM users WHERE id = '" + req.params.id + "'";
  // ruleid: org-js-sql-injection-concat
  db.query(query);

  // ok: org-js-sql-injection-concat
  db.query("SELECT * FROM users WHERE id = ?", [req.params.id]);

  // ruleid: org-js-command-injection-exec
  child_process.exec(input);

  // ruleid: org-js-sql-injection-direct, org-js-sql-injection-concat
  db.query("SELECT * FROM users WHERE id = " + req.query.id);

  // ruleid: org-js-code-injection-eval
  eval(input);

  // ruleid: org-js-reject-unauthorized-false
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

  // ruleid: org-js-weak-crypto-md5-sha1
  crypto.createHash('md5');

  // ruleid: org-js-insecure-math-random
  Math.random();

  // ruleid: org-js-path-traversal-fs
  fs.readFile(path.join('/base', req.query.file));

  // ruleid: org-js-open-redirect
  res.redirect(req.query.url);

  // ruleid: org-js-cors-wildcard-with-credentials
  cors({
    origin: "*",
    credentials: true
  });

  // ruleid: org-js-ssrf-axios-fetch
  axios.get(req.query.url);

  // ruleid: org-js-cookie-missing-httponly-secure
  res.cookie('session', 'val', { httpOnly: false });

  // ruleid: org-js-raw-innerhtml-xss
  document.getElementById('app').innerHTML = input;

  // ruleid: org-js-nosql-injection
  db.collection('users').find({ username: req.body.username, password: req.body.password });

  // ruleid: org-js-ssti-ejs
  ejs.render(input, {});
}

// Per-route rate limiting
function routesWithoutGlobalLimiter(app, loginLimiter, login) {
  // ruleid: org-js-route-missing-rate-limit
  app.post("/login", login);
  // ok: org-js-route-missing-rate-limit
  app.post("/login2", loginLimiter, login);
}

function routesBeforeAndAfterGlobalLimiter(app, save) {
  // ruleid: org-js-route-missing-rate-limit
  app.put("/early", save);
  app.use(rateLimit({ max: 10 }));
  // ok: org-js-route-missing-rate-limit
  app.put("/late", save);
}

function timersAndEval(userCode, saveTimeout) {
  // ok: org-js-code-injection-eval
  setTimeout(async () => { await save(); }, 100);
  // ok: org-js-code-injection-eval
  setTimeout(function () { save(); }, 100);
  // ok: org-js-code-injection-eval
  setInterval(tick, 1000);
  // ruleid: org-js-code-injection-eval
  setTimeout("run(" + userCode + ")", 100);
  // ruleid: org-js-code-injection-eval
  new Function(userCode);
}
