function calc(expr) {
  return eval(expr); // expect: js/no-eval
}

function handler(name) {
  return new Function("event", "return " + name + "(event)"); // expect: js/no-eval
}

function later(fnName) {
  setTimeout("run_" + fnName + "()", 100); // expect: js/no-eval
}
