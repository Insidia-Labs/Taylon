const fs = require("fs");
const path = require("path");

app.get("/files/:name", (req, res) => {
  const data = fs.readFileSync(path.join("/srv/files", req.params.name)); // expect: js/path-traversal
  res.sendFile(req.query.file); // expect: js/path-traversal
  res.send(data);
});
