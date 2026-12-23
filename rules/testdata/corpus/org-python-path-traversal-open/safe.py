import os
from flask import request
def read():
    with open(os.path.join("/srv/data", os.path.basename(request.args["name"]))) as f:
        return f.read()
