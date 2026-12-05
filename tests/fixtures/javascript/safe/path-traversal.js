const fs = require("fs");

app.get("/config", (req, res) => {
  res.send(fs.readFileSync("/etc/app/config.json"));
});
