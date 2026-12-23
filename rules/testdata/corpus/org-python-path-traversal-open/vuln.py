from flask import request
def read():
    with open("/srv/data/" + request.args["name"]) as f:
        return f.read()
