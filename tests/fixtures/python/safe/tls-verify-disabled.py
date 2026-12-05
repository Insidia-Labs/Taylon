import ssl

import requests


def fetch(url):
    return requests.get(url, timeout=5)


def pinned(url):
    return requests.get(url, verify="/etc/ssl/certs/internal-ca.pem")


def context():
    return ssl.create_default_context()


def configure(session, ctx):
    session.verify = True
    ctx.verify_mode = ssl.CERT_REQUIRED
