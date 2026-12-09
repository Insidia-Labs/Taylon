def run_fixed():
    exec("x = 1")


class Cursor:
    def exec(self, query):
        return query


def run(cursor, q):
    return cursor.exec(q)


compiled = compile("1 + 1", "<const>", "eval")
