app.post("/login", async (req, res) => {
  const email = String(req.body.email);
  const user = await User.findOne({ email });
  res.json(user);
});

app.get("/items/:id", (req, res) => {
  res.json(items.find((item) => item.id === req.params.id));
});
