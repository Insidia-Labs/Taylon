import jwt


def claims(token):
    return jwt.decode(token, options={"verify_signature": False})  # expect: py/jwt-no-verify


def legacy(token, key):
    return jwt.decode(token, key, verify=False)  # expect: py/jwt-no-verify
