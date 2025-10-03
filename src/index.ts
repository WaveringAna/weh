import type { Config } from './lib/types'
import { buildApp } from './routes'

const config: Config = {
    domain: (Bun.env.DOMAIN ?? 'https://dev.nekomimi.pet') as `https://${string}`,
    clientName: Bun.env.CLIENT_NAME ?? 'PDS-View'
}

const app = await buildApp(config)

export default {
    port: 80,
    fetch: app.fetch
};
