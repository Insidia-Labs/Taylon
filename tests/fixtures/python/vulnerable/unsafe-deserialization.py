import marshal as m
import pickle

import yaml


def load_session(blob):
    return pickle.loads(blob)  # expect: py/unsafe-deserialization


def load_config(stream):
    return yaml.load(stream)  # expect: py/unsafe-deserialization


def load_full(stream):
    return yaml.load(stream, Loader=yaml.Loader)  # expect: py/unsafe-deserialization


def load_code(data):
    return m.loads(data)  # expect: py/unsafe-deserialization
