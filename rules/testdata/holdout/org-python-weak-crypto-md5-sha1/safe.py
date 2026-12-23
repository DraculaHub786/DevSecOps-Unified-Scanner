import hashlib
def etag(data):
    return hashlib.sha256(data).hexdigest()
