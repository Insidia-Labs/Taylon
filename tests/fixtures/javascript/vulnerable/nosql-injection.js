app.post("/login", async (req, res) => {
  const user = await User.findOne({ email: req.body.email }); // expect: js/nosql-injection
  res.json(user);
});

app.get("/items", async (req, res) => {
  res.json(await Item.find(req.query)); // expect: js/nosql-injection
});
