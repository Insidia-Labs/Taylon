import hashlib


def digest(data):
    return hashlib.sha256(data).hexdigest()


def cache_key(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def by_name(data):
    return hashlib.new("sha512", data)
