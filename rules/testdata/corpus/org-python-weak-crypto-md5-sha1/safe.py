import hashlib, os
def digest(pw):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), os.urandom(16), 200000).hex()
