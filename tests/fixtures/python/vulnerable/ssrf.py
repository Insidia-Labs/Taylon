from urllib.request import urlopen

import requests


def proxy(host, path):
    return requests.get(f"https://{host}/{path}")  # expect: py/ssrf


def avatar(domain):
    return urlopen("http://" + domain + "/avatar.png")  # expect: py/ssrf


def generic(method, host):
    return requests.request(method, f"http://{host}/api")  # expect: py/ssrf
