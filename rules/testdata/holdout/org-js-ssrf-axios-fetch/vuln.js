app.post('/webhook/test', async (req, res) => {
  const r = await fetch(req.body.callback);
  res.json({ status: r.status });
});
