export function createUser() {
  return db.objects.create({ name: 'a' });
}

const session = new ClientSession();
void session;
