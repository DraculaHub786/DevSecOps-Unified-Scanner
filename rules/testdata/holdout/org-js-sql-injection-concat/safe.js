router.get('/search', (req, res) => {
  const term = req.query.q;
  pool.query('SELECT * FROM products WHERE name LIKE ?', [`%${term}%`], (e, rows) => res.json(rows));
});
