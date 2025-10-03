import { Hono } from "hono";
import { join } from "path";
import { Agent } from "@atproto/api";
import { OAuthSession } from "@atproto/oauth-client-node";

import {
  getOAuthClient,
  createClientMetadata,
  getCurrentKeys,
  sessionStore,
} from "./lib/oauth-client";
import type {
  Config,
  WispFsRecord,
  WispFsNode,
  WispFsFile,
  WispFsDirectory,
} from "./lib/types";
import { getCookieSecret } from "./lib/secrets";
import {
  signer,
  serializeCookie,
  deleteCookie,
  parseCookies,
  normalizePath,
  guessMime,
  rewriteCssAssetUrls,
  rewriteHtmlAssetUrls,
} from "./lib/utils";

const COOKIE_NAME = "bsid";

export async function buildApp(config: Config) {
  const app = new Hono();
  const client = await getOAuthClient(config);

  const publicDir = join(process.cwd(), "public");

  const COOKIE_SECRET = getCookieSecret();
  const { createSignedToken, verifySignedToken } = signer(COOKIE_SECRET);

  const servePublic = async (c: any, path: string) => {
    const filePath = join(publicDir, path);
    const file = Bun.file(filePath);
    if (!(await file.exists())) {
      return c.notFound();
    }
    const type = guessMime(path, "text/html; charset=utf-8");
    return new Response(file, { headers: { "Content-Type": type } });
  };

  app.get("/", async (c) => {
    return servePublic(c, "index.html");
  });

  app.get("/index.html", async (c) => {
    return servePublic(c, "index.html");
  });

  app.get("/editor.html", async (c) => {
    return servePublic(c, "editor.html");
  });

  app.get("/client-metadata.json", (c) => {
    return c.json(createClientMetadata(config));
  });

  app.get("/jwks.json", (c) => {
    const keys = getCurrentKeys();
    if (!keys.length) {
      return c.json({ keys: [] });
    }
    return c.json({
      keys: keys.map((k) => {
        const jwk = (k as any).publicJwk ?? k;
        const { d: _d, k: _k, ...pub } = jwk;
        return pub;
      }),
    });
  });

  app.get("/wisp/sites", async (c) => {
    try {
      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (!sub) return c.json({ sites: [] });

      const session = await client.restore(sub, "auto");
      const agent = new Agent(session);
      const list = await agent.com.atproto.repo.listRecords({
        repo: sub,
        collection: "place.wisp.fs",
        limit: 100,
      });
      if (!list.success) return c.json({ sites: [] });
      const sites = list.data.records
        .map(
          (r: { uri: string; cid: string; value: unknown }) =>
            (r.value as WispFsRecord).site,
        )
        .filter((s): s is string => typeof s === "string");
      return c.json({ sites });
    } catch (err) {
      console.error("List FS sites error", err);
      return c.json({ sites: [] });
    }
  });

  app.get("/wisp/fs/:site", async (c) => {
    try {
      const params = c.req.param();
      const site = params.site;
      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (!sub) return c.json({ error: "Authentication required" }, 401);

      const session = await client.restore(sub, "auto");
      const agent = new Agent(session);
      const rec = await agent.com.atproto.repo.getRecord({
        repo: sub,
        collection: "place.wisp.fs",
        rkey: site,
      });
      if (!rec.success) return c.json({ error: "Not found" }, 404);
      return c.json({ site, value: rec.data.value });
    } catch (err) {
      console.error("Get FS site error", err);
      return c.json({ error: "Failed" }, 500);
    }
  });

  async function uploadBlob(
    agent: Agent,
    bytes: Uint8Array,
    mimeType?: string,
  ) {
    const blob = new Blob([bytes], {
      type: mimeType || "application/octet-stream",
    });
    const res = await agent.com.atproto.repo.uploadBlob(blob);
    if (!res.success) throw new Error("Blob upload failed");
    return res.data.blob;
  }

  const extractBlobCid = (node: any): string | null => {
    if (!node) return null;
    const b = node.blob ?? node;
    if (!b) return null;
    if (typeof b === "string") return b;
    if (typeof b?.ref === "string") return b.ref;
    if (typeof b?.$link === "string") return b.$link;
    if (typeof b?.cid === "string") return b.cid;
    if (typeof b?.ref?.$link === "string") return b.ref.$link;
    return null;
  };

  const dataUrlToBytes = (
    dataUrl: string,
  ): { mime: string | undefined; bytes: Uint8Array } => {
    const m = dataUrl.match(/^data:([^;,]+)?(;base64)?,(.*)$/);
    if (!m)
      return { mime: undefined, bytes: new TextEncoder().encode(dataUrl) };
    const [, mime, isB64, data] = m as unknown as [
      string,
      string | undefined,
      string | undefined,
      string | undefined,
    ];
    if (isB64) {
      return {
        mime,
        bytes: Uint8Array.from(Buffer.from(data ?? "", "base64")),
      };
    }
    return {
      mime,
      bytes: new TextEncoder().encode(decodeURIComponent(data ?? "")),
    };
  };

  const ensureFsBlobs = async (
    agent: Agent,
    node: WispFsNode,
  ): Promise<WispFsNode> => {
    if (node.type === "directory") {
      const out: Record<string, WispFsNode> = {};
      for (const [name, child] of Object.entries(node.children)) {
        out[name] = await ensureFsBlobs(agent, child);
      }
      return { type: "directory", children: out };
    }
    const file: any = node as any;
    if (file.blob || typeof file.content === "string") return file;
    let bytes: Uint8Array | undefined;
    let mime: string | undefined = file.mimeType;
    if (file.dataUrl) {
      const conv = dataUrlToBytes(file.dataUrl);
      bytes = conv.bytes;
      mime = mime || conv.mime;
      delete (file as any).dataUrl;
    } else if (file.contentB64) {
      bytes = Uint8Array.from(Buffer.from(file.contentB64 ?? "", "base64"));
      delete (file as any).contentB64;
    } else if (file.data) {
      bytes = Uint8Array.from(Buffer.from(file.data ?? "", "base64"));
      delete (file as any).data;
    }
    if (bytes) {
      const blobRef = await uploadBlob(agent, bytes, mime);
      return {
        type: "file",
        blob: blobRef,
        mimeType: mime,
        size: bytes.byteLength,
        createdAt: file.createdAt,
      };
    }
    return file;
  };

  app.post("/wisp/fs", async (c) => {
    const rid = crypto.randomUUID().slice(0, 8);
    const ctx = (extra: Record<string, unknown> = {}) => ({
      route: "POST /wisp/fs",
      rid,
      t: new Date().toISOString(),
      ...extra,
    });
    try {
      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (!sub) return c.json({ error: "Authentication failed" }, 401);

      const body = await c.req.json<
        {
          site: string;
          files: Record<string, WispFsNode>;
          createdAt?: string;
        } & Partial<WispFsRecord>
      >();
      const site = String(body.site || "").trim();
      if (!site) return c.json({ error: "Missing site" }, 400);

      const session = await client.restore(sub, "auto");
      const agent = new Agent(session);

      const ensuredChildren: Record<string, WispFsNode> = {};
      for (const [name, node] of Object.entries(body.files || {})) {
        ensuredChildren[name] = await ensureFsBlobs(agent, node);
      }

      const record: WispFsRecord = {
        $type: "place.wisp.fs",
        site,
        files: ensuredChildren,
        createdAt: body.createdAt ?? new Date().toISOString(),
      };

      const putRes = await agent.com.atproto.repo.putRecord({
        repo: sub,
        collection: "place.wisp.fs",
        rkey: site,
        record: record as any,
        validate: false,
      });

      try {
        console.log(
          "[wisp/fs] putRecord",
          ctx({ site, uri: putRes.success ? putRes.data.uri : undefined }),
        );
      } catch {}

      return c.json({
        success: true,
        site,
        uri: putRes.success ? putRes.data.uri : undefined,
      });
    } catch (err) {
      console.error("Wisp FS upsert error", err);
      return c.json({ error: "FS upsert failed" }, 500);
    }
  });

  app.get("/wisp/site/:site/*", async (c) => {
    try {
      const rid = crypto.randomUUID().slice(0, 8);
      const params = c.req.param();
      const site = params.site;
      const wildcard = c.req.path.replace(/^\/wisp\/site\/[^/]+\/?/, "");
      const pathInSite = normalizePath(wildcard) || "index.html";

      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (!sub) {
        console.warn("[wisp/site] unauthenticated", { rid, site, pathInSite });
        return c.json({ error: "Authentication required" }, 401);
      }

      const session = await client.restore(sub, "auto");
      const agent = new Agent(session);

      const rec = await agent.com.atproto.repo.getRecord({
        repo: sub,
        collection: "place.wisp.fs",
        rkey: site,
      });
      if (!rec.success) {
        console.warn("[wisp/site] site not found", { rid, site, pathInSite });
        return c.json({ error: "Site not found" }, 404);
      }
      const fs = rec.data.value as unknown as WispFsRecord;

      const findNode = (
        root: Record<string, WispFsNode>,
        path: string,
      ): WispFsNode | null => {
        const clean = normalizePath(path);
        if (!clean) {
          return { type: "directory", children: root };
        }
        const parts = clean.split("/");
        let current:
          | WispFsNode
          | { type: "directory"; children: Record<string, WispFsNode> } = {
          type: "directory",
          children: root,
        };
        for (const segment of parts) {
          if (current.type !== "directory") return null;
          const next: WispFsNode | undefined = current.children[segment];
          if (!next) return null;
          current = next;
        }
        return current as WispFsNode;
      };

      const node = findNode(fs.files, pathInSite);
      if (!node) {
        console.warn("[wisp/site] file not found", { rid, site, pathInSite });
        return c.json({ error: "File not found" }, 404);
      }
      if (node.type === "directory") {
        const idx = findNode(
          (node as WispFsDirectory).children,
          "index.html",
        ) as WispFsFile | WispFsDirectory | null;
        if (!idx || idx.type !== "file") {
          console.warn("[wisp/site] index.html missing in directory", {
            rid,
            site,
            pathInSite,
          });
          return c.json({ error: "Not a file" }, 404);
        }
        const mime =
          (idx as any).mimeType ||
          guessMime("index.html", "text/html; charset=utf-8");
        if ((idx as any).content) {
          const html = (idx as any).content as string;
          const rewritten = rewriteHtmlAssetUrls(html, site);
          console.log("[wisp/site] serve html (content)", {
            rid,
            site,
            pathInSite,
            bytes: html.length,
          });
          return new Response(rewritten, { headers: { "Content-Type": mime } });
        }
        if ((idx as any).blob) {
          const cid = extractBlobCid((idx as any).blob);
          if (!cid) {
            console.warn("[wisp/site] missing cid for blob (index.html)", {
              rid,
              site,
              pathInSite,
            });
            return c.json({ error: "Blob CID missing" }, 500);
          }
          const blobRes = await agent.com.atproto.sync.getBlob({
            did: sub,
            cid,
          });
          console.log("[wisp/site] serve html (blob)", {
            rid,
            site,
            pathInSite,
          });
          try {
            const u8 = new Uint8Array(blobRes.data as any);
            const html = new TextDecoder().decode(u8);
            const rewritten = rewriteHtmlAssetUrls(html, site);
            return new Response(rewritten, {
              headers: { "Content-Type": mime },
            });
          } catch {
            return new Response(blobRes.data as any, {
              headers: { "Content-Type": mime },
            });
          }
        }
        return c.json({ error: "File missing content" }, 500);
      }

      const file = node as WispFsFile;
      const mime = file.mimeType || guessMime(pathInSite);
      if ((file as any).content) {
        const txt = String((file as any).content);
        if ((mime || "").startsWith("text/html")) {
          const rewritten = rewriteHtmlAssetUrls(txt, site);
          console.log("[wisp/site] serve file html (content)", {
            rid,
            site,
            pathInSite,
            bytes: txt.length,
          });
          return new Response(rewritten, { headers: { "Content-Type": mime } });
        }
        if ((mime || "").startsWith("text/css")) {
          const rewritten = rewriteCssAssetUrls(txt, site);
          console.log("[wisp/site] serve file css (content)", {
            rid,
            site,
            pathInSite,
            bytes: txt.length,
          });
          return new Response(rewritten, { headers: { "Content-Type": mime } });
        }
        console.log("[wisp/site] serve file (content)", {
          rid,
          site,
          pathInSite,
          bytes: txt.length,
        });
        return new Response(txt, { headers: { "Content-Type": mime } });
      }
      if ((file as any).blob) {
        const did: string = sub;
        const cid = (file as any).blob?.ref;
        if (!cid) {
          console.warn("[wisp/site] missing cid for blob file", {
            rid,
            site,
            pathInSite,
          });
          return c.json({ error: "Blob CID missing" }, 500);
        }
        const blobRes = await agent.com.atproto.sync.getBlob({ did, cid });
        console.log("[wisp/site] serve file (blob)", {
          rid,
          site,
          pathInSite,
          cid,
        });
        if ((mime || "").startsWith("text/html")) {
          try {
            const txt = new TextDecoder().decode(
              new Uint8Array(blobRes.data as any),
            );
            const rewritten = rewriteHtmlAssetUrls(txt, site);
            return new Response(rewritten, {
              headers: { "Content-Type": mime },
            });
          } catch {}
        }
        if ((mime || "").startsWith("text/css")) {
          try {
            const txt = new TextDecoder().decode(
              new Uint8Array(blobRes.data as any),
            );
            const rewritten = rewriteCssAssetUrls(txt, site);
            return new Response(rewritten, {
              headers: { "Content-Type": mime },
            });
          } catch {}
        }
        return new Response(blobRes.data as any, {
          headers: { "Content-Type": mime },
        });
      }
      return c.json({ error: "File missing content" }, 500);
    } catch (err) {
      console.error("Wisp FS render error", err);
      return c.json({ error: "Render failed" }, 500);
    }
  });

  app.post("/api/auth/signin", async (c) => {
    try {
      const { handle } = await c.req.json<{ handle: string }>();
      const state = crypto.randomUUID();
      const url = await client.authorize(handle, { state });
      return c.json({ url });
    } catch (err) {
      console.error("Signin error", err);
      return c.json({ error: "Authentication failed" }, 400);
    }
  });

  app.get("/api/auth/callback", async (c) => {
    try {
      const params = new URL(c.req.url).searchParams;
      const result = await client.callback(params);
      if (!result?.session) {
        return c.json({ error: "Authentication failed" }, 400);
      }
      const token = createSignedToken(result.session.sub);
      const cookie = serializeCookie(COOKIE_NAME, token, {
        maxAge: 60 * 60 * 24 * 7,
      });
      const res = c.redirect(config.domain + "/editor.html", 302);
      res.headers.set("Set-Cookie", cookie);
      return res;
    } catch (err) {
      console.error("Callback error", err);
      return c.json({ error: "Authentication failed" }, 400);
    }
  });

  app.get("/api/auth/status", async (c) => {
    try {
      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (!sub) return c.json({ authenticated: false });

      let oauthSession: OAuthSession | undefined;
      try {
        oauthSession = await client.restore(sub, "auto");
      } catch (_) {}

      if (!oauthSession) {
        const stored = await sessionStore.get(sub);
        if (!stored) {
          const res = c.json({ authenticated: false });
          res.headers.set("Set-Cookie", deleteCookie(COOKIE_NAME));
          return res;
        }
        return c.json({ authenticated: true, user: { sub } });
      }

      return c.json({
        authenticated: true,
        user: { sub, pds: oauthSession.serverMetadata.issuer },
      });
    } catch (err) {
      console.error("Status check error", err);
      return c.json({ authenticated: false });
    }
  });

  app.post("/api/auth/logout", async (c) => {
    try {
      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (sub) {
        await sessionStore.del(sub);
      }
      const res = c.json({ success: true });
      res.headers.set("Set-Cookie", deleteCookie(COOKIE_NAME));
      return res;
    } catch (err) {
      console.error("Logout error", err);
      return c.json({ error: "Logout failed" }, 500);
    }
  });

  app.post("/wisp/upload-zip", async (c): Promise<Response> => {
    const rid = crypto.randomUUID().slice(0, 8);
    try {
      const cookies = parseCookies(c.req.header("Cookie"));
      const token = cookies[COOKIE_NAME];
      const sub = token ? verifySignedToken(token) : null;
      if (!sub) return c.json({ error: "Authentication required" }, 401);

      const body = await c.req.parseBody();
      const zipFile = body["zip"];

      if (!zipFile || !(zipFile instanceof File)) {
        return c.json({ error: "No zip file provided" }, 400);
      }

      // Read the zip file
      const JSZip = (await import("jszip")).default;
      const zip = await JSZip.loadAsync(await zipFile.arrayBuffer());

      // Build file structure
      const buildFs = async (zip: any): Promise<Record<string, WispFsNode>> => {
        const root: Record<string, WispFsNode> = {};

        // Detect if all visible files are under a single root folder
        const filePaths = Object.keys(zip.files).filter(
          (p) => !zip.files[p].dir,
        );
        const isHiddenPath = (p: string) =>
          p.includes("__MACOSX") || p.split("/").some((seg) => seg.startsWith("."));
        const visiblePaths = filePaths.filter((p) => !isHiddenPath(p));
        let commonPrefix = "";

        if (visiblePaths.length > 0) {
          const topDirs = new Set(
            visiblePaths.map((p) => p.split("/")[0]).filter(Boolean),
          );
          const hasNested = visiblePaths.some((p) => p.includes("/"));
          if (topDirs.size === 1 && hasNested) {
            const onlyDir = Array.from(topDirs)[0];
            commonPrefix = onlyDir + "/";
            console.log(
              "[wisp/upload-zip] detected root folder, stripping:",
              commonPrefix,
            );
          }
        }

        const setPathInChildren = (
          children: Record<string, WispFsNode>,
          parts: string[],
          node: WispFsNode,
        ): void => {
          if (parts.length === 0) return;
          const [head, ...rest] = parts;
          if (!head) return;

          if (rest.length === 0) {
            children[head] = node;
            return;
          }

          if (!children[head] || children[head].type !== "directory") {
            children[head] = { type: "directory", children: {} };
          }
          const dir = children[head] as WispFsDirectory;
          setPathInChildren(dir.children, rest, node);
        };

        const setPath = (parts: string[], node: WispFsNode): void => {
          if (parts.length === 0) return;
          const [head, ...rest] = parts;
          if (!head) return;

          if (rest.length === 0) {
            root[head] = node;
            return;
          }

          if (!root[head] || root[head].type !== "directory") {
            root[head] = { type: "directory", children: {} };
          }
          const dir = root[head] as WispFsDirectory;
          setPathInChildren(dir.children, rest, node);
        };

        for (const [path, entry] of Object.entries(zip.files)) {
          const zipEntry = entry as any;
          if (zipEntry.dir) continue;

          // Skip hidden files and __MACOSX
          if (
            path.includes("__MACOSX") ||
            path.split("/").some((p: string) => p.startsWith("."))
          ) {
            continue;
          }

          // Strip common prefix if detected
          let cleanPath = path;
          if (commonPrefix && path.startsWith(commonPrefix)) {
            cleanPath = path.slice(commonPrefix.length);
          }

          // Skip if path is empty after stripping
          if (!cleanPath) continue;

          const parts = cleanPath.split("/").filter(Boolean);
          const mime = guessMime(cleanPath);

          // Check if it's text or binary
          const isText =
            mime.startsWith("text/") ||
            mime.includes("javascript") ||
            mime.includes("json") ||
            mime.includes("xml") ||
            mime.includes("svg");

          if (isText) {
            const content = await zipEntry.async("text");
            const node: WispFsFile = {
              type: "file",
              content,
              mimeType: mime,
              createdAt: new Date().toISOString(),
            };
            setPath(parts, node);
          } else {
            // Binary file - store as data URL for now
            const bytes = await zipEntry.async("uint8array");
            const base64 = Buffer.from(bytes).toString("base64");
            const dataUrl = `data:${mime};base64,${base64}`;
            const node: any = {
              type: "file",
              dataUrl,
              mimeType: mime,
              createdAt: new Date().toISOString(),
            };
            setPath(parts, node);
          }
        }

        return root;
      };

      const files = await buildFs(zip);

      console.log("[wisp/upload-zip] processed", {
        rid,
        fileCount: Object.keys(files).length,
      });

      return c.json({ success: true, files });
    } catch (err) {
      console.error("Zip upload error", err);
      return c.json({ error: "Failed to process zip file" }, 500);
    }
  });

  return app;
}
