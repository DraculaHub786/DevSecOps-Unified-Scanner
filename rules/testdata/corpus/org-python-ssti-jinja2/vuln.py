from flask import request
from jinja2 import Template
def hello():
    return Template("Hello " + request.args["name"]).render()
