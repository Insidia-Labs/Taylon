import sys


def calc(expr):
    return eval(expr)  # expect: py/no-eval


def from_argv():
    return eval(sys.argv[1])  # expect: py/no-eval


def formatted(name):
    return eval(f"lookup_{name}()")  # expect: py/no-eval
