def run_snippet(code):
    exec(code)  # expect: py/no-exec


def run_template(name):
    exec("handler_" + name + "()")  # expect: py/no-exec


def compiled(src):
    return compile(src, "<user>", "exec")  # expect: py/no-exec
