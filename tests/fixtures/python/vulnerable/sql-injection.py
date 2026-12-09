from sqlalchemy import text


def by_name(cursor, name):
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")  # expect: py/sql-injection


def by_id(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)  # expect: py/sql-injection


def by_email(conn, email):
    return conn.execute(text("SELECT * FROM users WHERE email = '" + email + "'"))  # expect: py/sql-injection


def sorted_users(User, order):
    return User.objects.raw("SELECT * FROM auth_user ORDER BY {}".format(order))  # expect: py/sql-injection
