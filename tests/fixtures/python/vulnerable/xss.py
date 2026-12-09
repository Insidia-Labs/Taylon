from django.utils.safestring import mark_safe
from jinja2 import Environment
from markupsafe import Markup


def greeting(name):
    return mark_safe("<b>Hello " + name + "</b>")  # expect: py/xss


def render(comment):
    return Markup(comment)  # expect: py/xss


env = Environment(autoescape=False)  # expect: py/xss
