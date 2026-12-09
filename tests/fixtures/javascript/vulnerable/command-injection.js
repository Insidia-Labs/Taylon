const cp = require("child_process");
const { execSync, spawn } = require("node:child_process");

function ping(host) {
  cp.exec("ping -c 1 " + host); // expect: js/command-injection
}

function archive(dir) {
  return execSync(`tar czf out.tgz ${dir}`); // expect: js/command-injection
}

function run(cmd) {
  return spawn(cmd, { shell: true }); // expect: js/command-injection
}

const util = require("util");
const execAsync = util.promisify(require("child_process").exec);

function list(dir) {
  return execAsync("ls " + dir); // expect: js/command-injection
}
