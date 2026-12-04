// Cas sains : requêtes paramétrées et textes qui ressemblent à du SQL.
export async function parId(knex: any, id: number) {
  return knex("users").where("id", id).first();
}

export async function parEmail(client: any, email: string) {
  return client.query("SELECT * FROM users WHERE email = $1", [email]);
}

export async function prisma(db: any, id: number) {
  return db.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
}

export const aide = "Select a file from the list, then choose where to save it: " + dossier;
export const message = `Delete from cart: ${produit}`;
