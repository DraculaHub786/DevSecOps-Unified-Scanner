const fs = require('fs');
const path = require('path');
app.get('/file', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/data', path.basename(req.query.name))));
});
