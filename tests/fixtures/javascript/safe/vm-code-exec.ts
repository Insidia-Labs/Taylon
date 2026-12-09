import * as vm from "vm";

export const version = vm.runInNewContext("1 + 1", {});
