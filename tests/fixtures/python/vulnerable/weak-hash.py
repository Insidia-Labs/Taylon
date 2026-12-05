import hashlib
from hashlib import sha1


def fingerprint(data):
    return hashlib.md5(data).hexdigest()  # expect: py/weak-hash


def legacy(data):
    return sha1(data).hexdigest()  # expect: py/weak-hash


def by_name(data):
    return hashlib.new("MD5", data)  # expect: py/weak-hash
