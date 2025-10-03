import type { BlobRef } from "@atproto/api";

export type Config = {
    domain: `https://${string}`,
    clientName: string
};

// removed: PlonkRecord

export interface HTMLWispRecord {
    uri: string;
    cid: string;
    value: {
        html: string;
    };
}

export interface CSSWispRecord {
    uri: string;
    cid: string;
    value: {
        css: string;
    };
}

export interface JSWispRecord {
    uri: string;
    cid: string;
    value: {
        js: string;
    };
}

// Virtual filesystem (Wisp FS)

export type WispFsNode = WispFsFile | WispFsDirectory;

export interface WispFsFileBase {
    type: 'file';
    mimeType?: string;
    size?: number;
    createdAt?: string;
}

export interface WispFsTextFile extends WispFsFileBase {
    content: string;
    blob?: never;
}

export interface WispFsBlobFile extends WispFsFileBase {
    blob: BlobRef;
    content?: never;
}

export type WispFsFile = WispFsTextFile | WispFsBlobFile;

export interface WispFsDirectory {
    type: 'directory';
    children: Record<string, WispFsNode>;
}

export interface WispFsRecord {
    $type: 'place.wisp.fs';
    site: string;
    files: Record<string, WispFsNode>;
    createdAt: string;
}
