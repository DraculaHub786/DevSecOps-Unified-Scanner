import json
def restore(path):
    with open(path) as f:
        return json.load(f)
