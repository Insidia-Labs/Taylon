from flask import request, send_from_directory


def download():
    return send_from_directory("/srv/uploads", request.args["name"])


def read_config():
    with open("/etc/app/config.toml") as f:
        return f.read()
