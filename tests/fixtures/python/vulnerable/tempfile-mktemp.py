import tempfile


def scratch():
    path = tempfile.mktemp(suffix=".txt")  # expect: py/tempfile-mktemp
    return open(path, "w")
