import subprocess
from flask import request
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)
