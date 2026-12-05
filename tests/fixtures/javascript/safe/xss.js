app.get("/hello", (req, res) => {
  res.json({ name: req.query.name });
});

app.get("/echo", (req, res) => {
  res.end(JSON.stringify({ query: req.query.q }));
});

app.get("/item", (req, res) => {
  res.send({ id: req.query.id });
});
