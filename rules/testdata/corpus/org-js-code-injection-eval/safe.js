const { evaluate } = require('mathjs');
app.post('/calc', (req, res) => {
  res.json({ result: evaluate(req.body.expression) });
});
