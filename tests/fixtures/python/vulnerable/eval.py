import sys


def calc(expr):
    return eval(expr)


def from_argv():
    return eval(sys.argv[1])


def formatted(name):
    return eval(f"lookup_{name}()")
