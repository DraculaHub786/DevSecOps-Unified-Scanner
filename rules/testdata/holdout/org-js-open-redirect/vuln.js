app.get('/out/:target', (req, res) => {
  res.redirect(302, req.params.target);
});
