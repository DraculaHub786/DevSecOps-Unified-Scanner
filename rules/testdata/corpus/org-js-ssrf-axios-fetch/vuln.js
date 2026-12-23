const axios = require('axios');
app.get('/preview', async (req, res) => {
  const r = await axios.get(req.query.url);
  res.send(r.data);
});
