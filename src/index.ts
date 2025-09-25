import { Hono } from 'hono'
import pug from 'pug'
import { join } from 'path'

import { getOAuthClient, createClientMetadata, getCurrentKeys, sessionStore } from './oauth-client'
import type { Config } from './types'
import type { WispFsRecord, WispFsNode, WispFsFile, WispFsDirectory } from './types'
import { createHmac, timingSafeEqual } from 'crypto'
import { OAuthSession } from '@atproto/oauth-client-node'
import { Agent } from '@atproto/api'
import { TID } from '@atproto/common-web'
import { Database } from 'bun:sqlite'

const config: Config = {
    // Prefer environment variables, fallback to defaults for local development
    domain: (Bun.env.DOMAIN ?? 'https://dev.nekomimi.pet') as `https://${string}`,
    clientName: Bun.env.CLIENT_NAME ?? 'PDS-View'
}

const app = new Hono()
const client = await getOAuthClient(config);

const templatePath = join(process.cwd(), 'views', 'index.pug')
const template = pug.compileFile(templatePath)

const COOKIE_NAME = 'bsid'

const appDb = new Database('oauth.db');
appDb.exec(`CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);

function getCookieSecret(): string {
    const row = appDb.prepare('SELECT value FROM app_config WHERE key = ?').get('cookie_secret') as { value: string } | undefined;
    if (row) return row.value;
    const newSecret = crypto.randomUUID().replace(/-/g, '');
    appDb.prepare('INSERT INTO app_config (key,value) VALUES (?,?)').run('cookie_secret', newSecret);
    return newSecret;
}

const COOKIE_SECRET = getCookieSecret();

const base64urlEncode = (buf: Buffer | Uint8Array) => Buffer.from(buf).toString('base64url')
const base64urlDecode = (str: string) => Buffer.from(str, 'base64url')

const sign = (msg: string) => createHmac('sha256', COOKIE_SECRET).update(msg).digest('base64url')

const createSignedToken = (sub: string) => {
    const payload = base64urlEncode(Buffer.from(JSON.stringify({ sub })))
    const sig = sign(payload)
    return `${payload}.${sig}`
}

const verifySignedToken = (token: string): string | null => {
    const parts = token.split('.')
    if (parts.length !== 2) return null
    const [payloadB64, sig] = parts as [string, string]
    if (!sig) return null
    const expected = sign(payloadB64)
    // constant-time compare
    if (sig.length !== expected.length) return null
    try {
        if (!timingSafeEqual(Buffer.from(sig, 'base64url'), Buffer.from(expected, 'base64url'))) return null
    } catch { return null }
    try {
        const json = JSON.parse(base64urlDecode(payloadB64).toString('utf8'))
        if (typeof json.sub === 'string') return json.sub
    } catch { /* ignore */ }
    return null
}

const serializeCookie = (name: string, value: string, opts: { maxAge?: number } = {}) => {
    const parts = [`${name}=${value}`]
    parts.push('HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/')
    if (opts.maxAge) parts.push(`Max-Age=${opts.maxAge}`)
    return parts.join('; ')
}
const deleteCookie = (name: string) => `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT`

const parseCookies = (cookieHeader?: string | null) => {
    const cookies: Record<string, string> = {}
    if (!cookieHeader) return cookies
    for (const pair of cookieHeader.split(';')) {
        const [k, ...vals] = pair.trim().split('=')
        if (!k) continue
        cookies[k] = decodeURIComponent(vals.join('=') || '')
    }
    return cookies
}

// --- Wisp FS helpers ---

const normalizePath = (p: string) => {
    if (!p) return ''
    try {
        // Remove query/hash and leading slash
        const url = new URL(p, 'https://local')
        p = url.pathname
    } catch {}
    if (p.startsWith('/')) p = p.slice(1)
    // collapse duplicate slashes and remove trailing slash (keep empty -> root)
    p = p.replace(/\/+/, '/').replace(/\/$/, '')
    return p
}

const guessMime = (path: string, fallback?: string) => {
    const lower = path.toLowerCase()
    if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'text/html; charset=utf-8'
    if (lower.endsWith('.css')) return 'text/css; charset=utf-8'
    if (lower.endsWith('.js') || lower.endsWith('.mjs')) return 'application/javascript; charset=utf-8'
    if (lower.endsWith('.json')) return 'application/json; charset=utf-8'
    if (lower.endsWith('.svg')) return 'image/svg+xml'
    if (lower.endsWith('.png')) return 'image/png'
    if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg'
    if (lower.endsWith('.gif')) return 'image/gif'
    if (lower.endsWith('.ico')) return 'image/x-icon'
    if (lower.endsWith('.webp')) return 'image/webp'
    if (lower.endsWith('.txt')) return 'text/plain; charset=utf-8'
    return fallback ?? 'application/octet-stream'
}

const findNode = (root: Record<string, WispFsNode>, path: string): WispFsNode | null => {
    const clean = normalizePath(path)
    if (!clean) {
        // root directory
        return { type: 'directory', children: root }
    }
    const parts = clean.split('/')
    let current: WispFsNode | { type: 'directory'; children: Record<string, WispFsNode> } = { type: 'directory', children: root }
    for (const segment of parts) {
        if (current.type !== 'directory') return null
        const next: WispFsNode | undefined = current.children[segment]
        if (!next) return null
        current = next
    }
    return current as WispFsNode
}

const rewriteHtmlAssetUrls = (html: string, site: string) => {
    const prefix = `/wisp/site/${site}/`
    // src/href with either single or double quotes
    html = html.replace(/\b(src|href)=("|')\/(?!wisp\/site\/)([^"'#?]+)\2/g, (_m, attr, q, path) => `${attr}=${q}${prefix}${path}${q}`)
    // srcset candidates
    html = html.replace(/\bsrcset=("|')([^"']+)(\1)/g, (_m: unknown, q: string, val: string) => {
        const rewritten = val.replace(/(^|[,\s])\/(?!wisp\/site\/)([^\s,]+)/g, (_m2: unknown, sep: string, p: string) => `${sep}${prefix}${p}`)
        return `srcset=${q}${rewritten}${q}`
    })
    return html
}

const rewriteCssAssetUrls = (css: string, site: string) => {
    const prefix = `/wisp/site/${site}/`
    return css.replace(/url\((\s*["']?)\/(?!wisp\/site\/)([^\)"']+)(["']?\s*)\)/g, (_m, pre, path, post) => `url(${pre}${prefix}${path}${post})`)
}

const dataUrlToBytes = (dataUrl: string): { mime: string | undefined; bytes: Uint8Array } => {
    const m = dataUrl.match(/^data:([^;,]+)?(;base64)?,(.*)$/)
    if (!m) return { mime: undefined, bytes: new TextEncoder().encode(dataUrl) }
    const [, mime, isB64, data] = m as unknown as [string, string | undefined, string | undefined, string | undefined]
    if (isB64) {
        return { mime, bytes: Uint8Array.from(Buffer.from(data ?? '', 'base64')) }
    }
    // percent-encoded
    return { mime, bytes: new TextEncoder().encode(decodeURIComponent(data ?? '')) }
}

const uploadBlob = async (agent: Agent, bytes: Uint8Array, mimeType?: string) => {
    const blob = new Blob([bytes], { type: mimeType || 'application/octet-stream' })
    const res = await agent.com.atproto.repo.uploadBlob(blob)
    if (!res.success) throw new Error('Blob upload failed')
    return res.data.blob
}

const extractBlobCid = (node: any): string | null => {
    if (!node) return null
    const b = node.blob ?? node
    if (!b) return null
    if (typeof b === 'string') return b
    if (typeof b?.ref === 'string') return b.ref
    if (typeof b?.$link === 'string') return b.$link
    if (typeof b?.cid === 'string') return b.cid
    if (typeof b?.ref?.$link === 'string') return b.ref.$link
    return null
}

// Walk FS tree and replace transient data fields with uploaded BlobRef
const ensureFsBlobs = async (agent: Agent, node: WispFsNode): Promise<WispFsNode> => {
    if (node.type === 'directory') {
        const out: Record<string, WispFsNode> = {}
        for (const [name, child] of Object.entries(node.children)) {
            out[name] = await ensureFsBlobs(agent, child)
        }
        return { type: 'directory', children: out }
    }
    // file
    const file: any = node as any
    // If it already has a proper BlobRef or plain text content, leave as-is
    if (file.blob || typeof file.content === 'string') return file
    // Support custom fields for upload: data (base64), contentB64, or dataUrl
    let bytes: Uint8Array | undefined
    let mime: string | undefined = file.mimeType
    if (file.dataUrl) {
        const conv = dataUrlToBytes(file.dataUrl)
        bytes = conv.bytes
        mime = mime || conv.mime
        delete (file as any).dataUrl
    } else if (file.contentB64) {
        bytes = Uint8Array.from(Buffer.from(file.contentB64 ?? '', 'base64'))
        delete (file as any).contentB64
    } else if (file.data) {
        bytes = Uint8Array.from(Buffer.from(file.data ?? '', 'base64'))
        delete (file as any).data
    }
    if (bytes) {
        const blobRef = await uploadBlob(agent, bytes, mime)
        return { type: 'file', blob: blobRef, mimeType: mime, size: bytes.byteLength, createdAt: file.createdAt }
    }
    return file
}

app.get('/', (c) => {
    const html = template({
        title: 'OAuth Backend',
        domain: config.domain,
        clientName: config.clientName
    })
    return c.html(html)
});

app.get('/client-metadata.json', (c) => {
    return c.json(createClientMetadata(config))
});

app.get('/jwks.json', (c) => {
    const keys = getCurrentKeys();
    if (!keys.length) {
        return c.json({ keys: [] });
    }
    return c.json({
        keys: keys.map(k => {
            const jwk = (k as any).publicJwk ?? k;
            const { d: _d, k: _k, ...pub } = jwk;
            return pub;
        })
    })
});

// List available FS sites for current user
app.get('/wisp/sites', async (c) => {
    try {
        const cookies = parseCookies(c.req.header('Cookie'))
        const token = cookies[COOKIE_NAME]
        const sub = token ? verifySignedToken(token) : null
        if (!sub) return c.json({ sites: [] })

        const session = await client.restore(sub, 'auto')
        const agent = new Agent(session)
        const list = await agent.com.atproto.repo.listRecords({ repo: sub, collection: 'place.wisp.fs', limit: 100 })
        if (!list.success) return c.json({ sites: [] })
        const sites = list.data.records
            .map((r: { uri: string; cid: string; value: unknown }) => (r.value as WispFsRecord).site)
            .filter((s): s is string => typeof s === 'string')
        return c.json({ sites })
    } catch (err) {
        console.error('List FS sites error', err)
        return c.json({ sites: [] })
    }
})

// Fetch an FS record by site
app.get('/wisp/fs/:site', async (c) => {
    try {
        const params = c.req.param()
        const site = params.site
        const cookies = parseCookies(c.req.header('Cookie'))
        const token = cookies[COOKIE_NAME]
        const sub = token ? verifySignedToken(token) : null
        if (!sub) return c.json({ error: 'Authentication required' }, 401)

        const session = await client.restore(sub, 'auto')
        const agent = new Agent(session)
        const rec = await agent.com.atproto.repo.getRecord({ repo: sub, collection: 'place.wisp.fs', rkey: site })
        if (!rec.success) return c.json({ error: 'Not found' }, 404)
        return c.json({ site, value: rec.data.value })
    } catch (err) {
        console.error('Get FS site error', err)
        return c.json({ error: 'Failed' }, 500)
    }
})

// Create/update a virtual filesystem at POST /wisp/fs
app.post('/wisp/fs', async (c) => {
    const rid = crypto.randomUUID().slice(0, 8);
    const ctx = (extra: Record<string, unknown> = {}) => ({ route: 'POST /wisp/fs', rid, t: new Date().toISOString(), ...extra });
    try {
        const cookies = parseCookies(c.req.header('Cookie'))
        const token = cookies[COOKIE_NAME]
        const sub = token ? verifySignedToken(token) : null
        if (!sub) return c.json({ error: 'Authentication failed' }, 401)

        const body = await c.req.json<{ site: string; files: Record<string, WispFsNode>; createdAt?: string } & Partial<WispFsRecord>>()
        const site = String(body.site || '').trim()
        if (!site) return c.json({ error: 'Missing site' }, 400)

        const session = await client.restore(sub, 'auto')
        const agent = new Agent(session)

        // Ensure blobs present for binary content
        const ensuredChildren: Record<string, WispFsNode> = {}
        for (const [name, node] of Object.entries(body.files || {})) {
            ensuredChildren[name] = await ensureFsBlobs(agent, node)
        }

        const record: WispFsRecord = {
            $type: 'place.wisp.fs',
            site,
            files: ensuredChildren,
            createdAt: body.createdAt ?? new Date().toISOString(),
        }

        const putRes = await agent.com.atproto.repo.putRecord({
            repo: sub,
            collection: 'place.wisp.fs',
            rkey: site,
            record: record as any,
            validate: false,
        })

        try { console.log('[wisp/fs] putRecord', ctx({ site, uri: putRes.success ? (putRes.data.uri) : undefined })) } catch {}

        return c.json({ success: true, site, uri: putRes.success ? putRes.data.uri : undefined })
    } catch (err) {
        console.error('Wisp FS upsert error', err)
        return c.json({ error: 'FS upsert failed' }, 500)
    }
})

// Render a specific file from the filesystem
app.get('/wisp/site/:site/*', async (c) => {
    try {
        const rid = crypto.randomUUID().slice(0, 8)
        const params = c.req.param()
        const site = params.site
        // everything after /wisp/site/:site/
        const wildcard = c.req.path.replace(/^\/wisp\/site\/[^/]+\/?/, '')
        const pathInSite = normalizePath(wildcard) || 'index.html'

        const cookies = parseCookies(c.req.header('Cookie'))
        const token = cookies[COOKIE_NAME]
        const sub = token ? verifySignedToken(token) : null
        if (!sub) {
            console.warn('[wisp/site] unauthenticated', { rid, site, pathInSite })
            return c.json({ error: 'Authentication required' }, 401)
        }

        const session = await client.restore(sub, 'auto')
        const agent = new Agent(session)

        const rec = await agent.com.atproto.repo.getRecord({ repo: sub, collection: 'place.wisp.fs', rkey: site })
        if (!rec.success) {
            console.warn('[wisp/site] site not found', { rid, site, pathInSite })
            return c.json({ error: 'Site not found' }, 404)
        }
        const fs = rec.data.value as unknown as WispFsRecord

        const node = findNode(fs.files, pathInSite)
        if (!node) {
            console.warn('[wisp/site] file not found', { rid, site, pathInSite })
            return c.json({ error: 'File not found' }, 404)
        }
        if (node.type === 'directory') {
            // Try index.html within directory
            const idx = findNode((node as WispFsDirectory).children, 'index.html') as (WispFsFile | WispFsDirectory | null)
            if (!idx || idx.type !== 'file') {
                console.warn('[wisp/site] index.html missing in directory', { rid, site, pathInSite })
                return c.json({ error: 'Not a file' }, 404)
            }
            const mime = (idx as any).mimeType || guessMime('index.html', 'text/html; charset=utf-8')
            if ((idx as any).content) {
                const html = (idx as any).content as string
                const rewritten = rewriteHtmlAssetUrls(html, site)
                console.log('[wisp/site] serve html (content)', { rid, site, pathInSite, bytes: html.length })
                return new Response(rewritten, { headers: { 'Content-Type': mime } })
            }
            if ((idx as any).blob) {
                const cid = extractBlobCid((idx as any).blob)
                if (!cid) {
                    console.warn('[wisp/site] missing cid for blob (index.html)', { rid, site, pathInSite })
                    return c.json({ error: 'Blob CID missing' }, 500)
                }
                const blobRes = await agent.com.atproto.sync.getBlob({ did: sub, cid })
                console.log('[wisp/site] serve html (blob)', { rid, site, pathInSite })
                // Best effort: convert to text and rewrite, else return raw
                try {
                    const u8 = new Uint8Array(blobRes.data as any)
                    const html = new TextDecoder().decode(u8)
                    const rewritten = rewriteHtmlAssetUrls(html, site)
                    return new Response(rewritten, { headers: { 'Content-Type': mime } })
                } catch {
                    return new Response(blobRes.data as any, { headers: { 'Content-Type': mime } })
                }
            }
            return c.json({ error: 'File missing content' }, 500)
        }

        const file = node as WispFsFile
        const mime = file.mimeType || guessMime(pathInSite)
        if ((file as any).content) {
            const txt = String((file as any).content)
            if ((mime || '').startsWith('text/html')) {
                const rewritten = rewriteHtmlAssetUrls(txt, site)
                console.log('[wisp/site] serve file html (content)', { rid, site, pathInSite, bytes: txt.length })
                return new Response(rewritten, { headers: { 'Content-Type': mime } })
            }
            if ((mime || '').startsWith('text/css')) {
                const rewritten = rewriteCssAssetUrls(txt, site)
                console.log('[wisp/site] serve file css (content)', { rid, site, pathInSite, bytes: txt.length })
                return new Response(rewritten, { headers: { 'Content-Type': mime } })
            }
            console.log('[wisp/site] serve file (content)', { rid, site, pathInSite, bytes: txt.length })
            return new Response(txt, { headers: { 'Content-Type': mime } })
        }
        if ((file as any).blob) {
            const did: string = sub
            const cid = file.blob?.ref
            if (!cid) {
                console.warn('[wisp/site] missing cid for blob file', { rid, site, pathInSite })
                return c.json({ error: 'Blob CID missing' }, 500)
            }
            const blobRes = await agent.com.atproto.sync.getBlob({ did, cid })
            console.log('[wisp/site] serve file (blob)', { rid, site, pathInSite, cid })
            if ((mime || '').startsWith('text/html')) {
                try {
                    const txt = new TextDecoder().decode(new Uint8Array(blobRes.data as any))
                    const rewritten = rewriteHtmlAssetUrls(txt, site)
                    return new Response(rewritten, { headers: { 'Content-Type': mime } })
                } catch {}
            }
            if ((mime || '').startsWith('text/css')) {
                try {
                    const txt = new TextDecoder().decode(new Uint8Array(blobRes.data as any))
                    const rewritten = rewriteCssAssetUrls(txt, site)
                    return new Response(rewritten, { headers: { 'Content-Type': mime } })
                } catch {}
            }
            return new Response(blobRes.data as any, { headers: { 'Content-Type': mime } })
        }
        return c.json({ error: 'File missing content' }, 500)
    } catch (err) {
        console.error('Wisp FS render error', err)
        return c.json({ error: 'Render failed' }, 500)
    }
})

app.post('/api/auth/signin', async (c) => {
    try {
        const { handle } = await c.req.json<{ handle: string }>()
        const state = crypto.randomUUID()
        const url = await client.authorize(handle, { state })
        return c.json({ url })
    } catch (err) {
        console.error('Signin error', err)
        return c.json({ error: 'Authentication failed' }, 400)
    }
});

app.get('/api/auth/callback', async (c) => {
    try {
        const params = new URL(c.req.url).searchParams
        const result = await client.callback(params)
        if (!result?.session) {
            return c.json({ error: 'Authentication failed' }, 400)
        }
        const token = createSignedToken(result.session.sub)
        const cookie = serializeCookie(COOKIE_NAME, token, { maxAge: 60 * 60 * 24 * 7 })
        const res = c.redirect(config.domain, 302)
        res.headers.set('Set-Cookie', cookie)
        return res
    } catch (err) {
        console.error('Callback error', err)
        return c.json({ error: 'Authentication failed' }, 400)
    }
});

app.get('/api/auth/status', async (c) => {
    try {
        const cookies = parseCookies(c.req.header('Cookie'))
        const token = cookies[COOKIE_NAME]
        const sub = token ? verifySignedToken(token) : null
        if (!sub) return c.json({ authenticated: false })

        let oauthSession: OAuthSession | undefined;
        try {
            oauthSession = await client.restore(sub, 'auto');
        } catch (_) {
        }

        if (!oauthSession) {
            const stored = await sessionStore.get(sub)
            if (!stored) {
                const res = c.json({ authenticated: false })
                res.headers.set('Set-Cookie', deleteCookie(COOKIE_NAME))
                return res
            }
            return c.json({ authenticated: true, user: { sub } })
        }

        return c.json({ authenticated: true, user: { sub, pds: oauthSession.serverMetadata.issuer } })
    } catch (err) {
        console.error('Status check error', err)
        return c.json({ authenticated: false })
    }
});

app.post('/api/auth/logout', async (c) => {
    try {
        const cookies = parseCookies(c.req.header('Cookie'))
        const token = cookies[COOKIE_NAME]
        const sub = token ? verifySignedToken(token) : null
        if (sub) {
            await sessionStore.del(sub)
        }
        const res = c.json({ success: true })
        res.headers.set('Set-Cookie', deleteCookie(COOKIE_NAME))
        return res
    } catch (err) {
        console.error('Logout error', err)
        return c.json({ error: 'Logout failed' }, 500)
    }
});

// removed legacy plonk routes

export default {
    port: 80,
    fetch: app.fetch
};
