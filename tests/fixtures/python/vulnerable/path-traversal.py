import os

from flask import request, send_file


def download():
    return send_file(request.args["name"])  # expect: py/path-traversal


def read_upload():
    with open(os.path.join("/srv/uploads", request.args.get("file"))) as f:  # expect: py/path-traversal
        return f.read()
