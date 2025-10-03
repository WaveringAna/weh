import { Database } from 'bun:sqlite'

const appDb = new Database('oauth.db');
appDb.exec(`CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);

export function getCookieSecret(): string {
    const row = appDb.prepare('SELECT value FROM app_config WHERE key = ?').get('cookie_secret') as { value: string } | undefined;
    if (row) return row.value;
    const newSecret = crypto.randomUUID().replace(/-/g, '');
    appDb.prepare('INSERT INTO app_config (key,value) VALUES (?,?)').run('cookie_secret', newSecret);
    return newSecret;
}


