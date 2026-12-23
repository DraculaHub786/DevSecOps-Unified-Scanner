from flask import request
def report(conn):
    uid = request.args.get("uid")
    return conn.cursor().execute("SELECT * FROM reports WHERE user_id = %s", (uid,))
