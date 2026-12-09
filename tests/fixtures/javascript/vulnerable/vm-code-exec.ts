import vm from "node:vm";

export function sandbox(code: string) {
  return vm.runInNewContext(code, {}); // expect: js/vm-code-exec
}

export function compile(source: string) {
  return new vm.Script(source); // expect: js/vm-code-exec
}
