export async function byName(db: any, name: string) {
  return db.query(`SELECT * FROM users WHERE name = '${name}'`); // expect: js/sql-injection
}

export async function byId(pool: any, id: string) {
  return pool.query("SELECT * FROM users WHERE id = " + id); // expect: js/sql-injection
}

export async function sorted(prisma: any, order: string) {
  return prisma.$queryRawUnsafe(`SELECT * FROM users ORDER BY ${order}`); // expect: js/sql-injection
}
