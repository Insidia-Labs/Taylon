const two = eval("1 + 1");
const add = new Function("a", "b", "return a + b");

function later(fn) {
  setTimeout(fn, 100);
}

const evaluator = { eval: (x) => x };
evaluator.eval(two);
