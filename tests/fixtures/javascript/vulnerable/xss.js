app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>"); // expect: js/xss
});

app.get("/search", (req, res) => {
  res.status(200).send("<p>" + req.query.q + "</p>"); // expect: js/xss
});
