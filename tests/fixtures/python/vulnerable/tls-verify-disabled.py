import ssl

import httpx
import requests


def fetch(url):
    return requests.get(url, verify=False)  # expect: py/tls-verify-disabled


def client():
    return httpx.Client(verify=False)  # expect: py/tls-verify-disabled


def context():
    return ssl._create_unverified_context()  # expect: py/tls-verify-disabled


def session_post(session, url, body):
    return session.post(url, json=body, verify=False)  # expect: py/tls-verify-disabled
