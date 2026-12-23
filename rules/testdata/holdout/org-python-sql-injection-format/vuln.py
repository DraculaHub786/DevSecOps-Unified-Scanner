from flask import request
def report(conn):
    uid = request.args.get("uid")
    return conn.cursor().execute(f"SELECT * FROM reports WHERE user_id = {uid}")
