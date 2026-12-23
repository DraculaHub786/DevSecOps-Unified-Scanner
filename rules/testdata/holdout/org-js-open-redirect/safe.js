app.get('/out/:target', (req, res) => {
  res.redirect(302, '/links/' + encodeURIComponent(req.params.target));
});
