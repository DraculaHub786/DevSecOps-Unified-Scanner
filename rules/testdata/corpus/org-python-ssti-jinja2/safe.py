from flask import request
from jinja2 import Template
def hello():
    return Template("Hello {{ name }}").render(name=request.args["name"])
