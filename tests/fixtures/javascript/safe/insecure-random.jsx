const crypto = require("crypto");

const resetToken = crypto.randomBytes(32).toString("hex");
const jitter = Math.random() * 100;

function TokenList({ items }) {
  return items.map((item) => <li key={Math.random()}>{item}</li>);
}
