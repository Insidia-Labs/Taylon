const { execFile, spawn, exec } = require("child_process");

function ping(host) {
  execFile("ping", ["-c", "1", host]);
}

function list(dir) {
  return spawn("ls", ["-la", dir]);
}

exec("git status --short");

const pattern = /a+/;
pattern.exec(process.argv[2]);
