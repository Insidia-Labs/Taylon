export async function byName(db: any, name: string) {
  return db.query("SELECT * FROM users WHERE name = $1", [name]);
}

export async function tagged(prisma: any, id: string) {
  return prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
}
