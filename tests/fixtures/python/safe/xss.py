from django.utils.html import format_html
from django.utils.safestring import mark_safe
from jinja2 import Environment, select_autoescape


def greeting(name):
    return format_html("<b>Hello {}</b>", name)


ICON = mark_safe("<svg></svg>")
env = Environment(autoescape=select_autoescape())
