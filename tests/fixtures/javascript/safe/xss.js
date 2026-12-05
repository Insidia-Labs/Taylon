app.get("/hello", (req, res) => {
  res.json({ name: req.query.name });
});

app.get("/echo", (req, res) => {
  res.end(JSON.stringify({ query: req.query.q }));
});
