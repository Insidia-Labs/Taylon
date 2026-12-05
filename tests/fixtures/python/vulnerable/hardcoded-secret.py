import psycopg2

DB_PASSWORD = "s3cr3t-Pa55word"  # expect: py/hardcoded-secret
STRIPE_API_KEY = "k8Jd93LmQp2Zx7v"  # expect: py/hardcoded-secret


class Client:
    def __init__(self):
        self.auth_token = "tk_7f6e5d4c3b2a"  # expect: py/hardcoded-secret


def connect():
    return psycopg2.connect(host="db", user="app", password="hunter22!")  # expect: py/hardcoded-secret


SETTINGS = {"client_secret": "a8f5f167f44f4964e6c998dee827110c"}  # expect: py/hardcoded-secret
ADMIN_PASSWORD = "password123"  # expect: py/hardcoded-secret
JWT_SECRET = "abc" "D3fgh1jk"  # expect: py/hardcoded-secret
