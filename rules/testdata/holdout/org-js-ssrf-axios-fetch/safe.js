app.post('/webhook/test', async (req, res) => {
  const r = await fetch('https://hooks.internal.example/ping');
  res.json({ status: r.status });
});
