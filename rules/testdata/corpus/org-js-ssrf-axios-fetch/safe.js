const axios = require('axios');
app.get('/preview', async (req, res) => {
  const r = await axios.get('https://api.internal.example/preview');
  res.send(r.data);
});
