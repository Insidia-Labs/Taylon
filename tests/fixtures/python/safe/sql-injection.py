def by_name(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))


def count(cursor):
    cursor.execute("SELECT count(*) FROM users")


def record(cursor, ids):
    cursor.executemany("INSERT INTO seen (id) VALUES (?)", [(i,) for i in ids])


def enqueue(jobs, job_id):
    jobs.execute("job:" + job_id)
