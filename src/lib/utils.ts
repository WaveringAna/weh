import { createHmac, timingSafeEqual } from 'crypto'

import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export const base64urlEncode = (buf: Buffer | Uint8Array) => Buffer.from(buf).toString('base64url')
export const base64urlDecode = (str: string) => Buffer.from(str, 'base64url')

export const serializeCookie = (name: string, value: string, opts: { maxAge?: number } = {}) => {
    const parts = [`${name}=${value}`]
    parts.push('HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/')
    if (opts.maxAge) parts.push(`Max-Age=${opts.maxAge}`)
    return parts.join('; ')
}

export const deleteCookie = (name: string) => `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT`

export const parseCookies = (cookieHeader?: string | null) => {
    const cookies: Record<string, string> = {}
    if (!cookieHeader) return cookies
    for (const pair of cookieHeader.split(';')) {
        const [k, ...vals] = pair.trim().split('=')
        if (!k) continue
        cookies[k] = decodeURIComponent(vals.join('=') || '')
    }
    return cookies
}

export const normalizePath = (p: string) => {
    if (!p) return ''
    try {
        const url = new URL(p, 'https://local')
        p = url.pathname
    } catch {}
    if (p.startsWith('/')) p = p.slice(1)
    p = p.replace(/\/+/, '/').replace(/\/$/, '')
    return p
}

export const guessMime = (path: string, fallback?: string) => {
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

export const rewriteHtmlAssetUrls = (html: string, site: string) => {
    const prefix = `/wisp/site/${site}/`
    html = html.replace(/\b(src|href)=("|')\/(?!wisp\/site\/)([^"'#?]+)\2/g, (_m, attr, q, path) => `${attr}=${q}${prefix}${path}${q}`)
    html = html.replace(/\bsrcset=("|')([^"']+)(\1)/g, (_m: unknown, q: string, val: string) => {
        const rewritten = val.replace(/(^|[,\s])\/(?!wisp\/site\/)([^\s,]+)/g, (_m2: unknown, sep: string, p: string) => `${sep}${prefix}${p}`)
        return `srcset=${q}${rewritten}${q}`
    })
    return html
}

export const rewriteCssAssetUrls = (css: string, site: string) => {
    const prefix = `/wisp/site/${site}/`
    return css.replace(/url\((\s*["']?)\/(?!wisp\/site\/)([^\)"']+)(["']?\s*)\)/g, (_m, pre, path, post) => `url(${pre}${prefix}${path}${post})`)
}

export const constantTimeEqualB64Url = (a: string, b: string) => {
    if (a.length !== b.length) return false
    try {
        return timingSafeEqual(Buffer.from(a, 'base64url'), Buffer.from(b, 'base64url'))
    } catch { return false }
}

export const signer = (secret: string) => {
    const sign = (msg: string) => createHmac('sha256', secret).update(msg).digest('base64url')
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
        if (sig.length !== expected.length) return null
        if (!constantTimeEqualB64Url(sig, expected)) return null
        try {
            const json = JSON.parse(base64urlDecode(payloadB64).toString('utf8'))
            if (typeof json.sub === 'string') return json.sub
        } catch {}
        return null
    }
    return { createSignedToken, verifySignedToken }
}


