app.get('/login', (req, res) => {
  res.cookie('session', req.query.token, { httpOnly: true, secure: true, sameSite: 'strict' });
  res.send('ok');
});
