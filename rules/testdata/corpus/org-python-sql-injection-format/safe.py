from flask import request
def find(cur):
    name = request.args["name"]
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    return cur.fetchall()
