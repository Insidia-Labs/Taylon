import json

import yaml


def load_config(stream):
    return yaml.safe_load(stream)


def load_explicit(stream):
    return yaml.load(stream, Loader=yaml.SafeLoader)


def load_session(blob):
    return json.loads(blob)
