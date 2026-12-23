app.get('/login', (req, res) => {
  res.cookie('session', req.query.token);
  res.send('ok');
});
