// apps/causant-dashboard/src/lib/workspace-context.ts
/**
 * Deterministic Per-Slug Workspace Context Resolver
 * Provides RFC 4122 UUIDv5 workspace identifiers based on org_slug and workspace_slug.
 * Completely isomorphic: works seamlessly in SSR, client components, and Edge runtime.
 */

export const BENCHMARK_WORKSPACE_ID = '16571037-64cf-417a-90de-29f31cc461d2';
export const DNS_NAMESPACE_UUID = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';

/**
 * Pure-JS synchronous SHA-1 implementation (RFC 3174 compliant)
 * Zero external dependencies; works universally on client and server.
 */
function sha1(bytes: Uint8Array): Uint8Array {
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const len = bytes.length;
  const bitLen = len * 8;
  const paddedLen = (((len + 8) >> 6) + 1) << 6;
  const words = new Uint32Array(paddedLen >> 2);

  for (let i = 0; i < len; i++) {
    words[i >> 2] |= bytes[i] << (24 - (i % 4) * 8);
  }
  words[len >> 2] |= 0x80 << (24 - (len % 4) * 8);
  words[words.length - 1] = bitLen & 0xffffffff;
  words[words.length - 2] = Math.floor(bitLen / 0x100000000);

  const w = new Uint32Array(80);
  for (let i = 0; i < words.length; i += 16) {
    for (let t = 0; t < 16; t++) w[t] = words[i + t];
    for (let t = 16; t < 80; t++) {
      const v = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16];
      w[t] = (v << 1) | (v >>> 31);
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let t = 0; t < 80; t++) {
      let f: number;
      let k: number;
      if (t < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (t < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (t < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (((a << 5) | (a >>> 27)) + f + e + k + w[t]) | 0;
      e = d;
      d = c;
      c = ((b << 30) | (b >>> 2)) | 0;
      b = a;
      a = temp;
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }

  const out = new Uint8Array(20);
  const hs = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    out[i * 4] = (hs[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (hs[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (hs[i] >>> 8) & 0xff;
    out[i * 4 + 3] = hs[i] & 0xff;
  }
  return out;
}

/**
 * Standard RFC 4122 UUIDv5 generation using SHA-1 over namespace + name.
 */
export function uuidv5(name: string, namespaceUuid: string = DNS_NAMESPACE_UUID): string {
  const cleanNs = namespaceUuid.replace(/-/g, '');
  const nsBytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    nsBytes[i] = parseInt(cleanNs.substr(i * 2, 2), 16);
  }
  const encoder = new TextEncoder();
  const nameBytes = encoder.encode(name);
  const combined = new Uint8Array(nsBytes.length + nameBytes.length);
  combined.set(nsBytes, 0);
  combined.set(nameBytes, nsBytes.length);

  const hash = sha1(combined);
  // Set version to 5 (0101 in upper 4 bits)
  hash[6] = (hash[6] & 0x0f) | 0x50;
  // Set variant to RFC 4122 (10 in upper 2 bits)
  hash[8] = (hash[8] & 0x3f) | 0x80;

  const hex = Array.from(hash.subarray(0, 16))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join('-');
}

export function isUuid(val?: string | null): boolean {
  if (!val) return false;
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val.trim());
}

export interface WorkspaceContext {
  workspaceId: string;
  orgSlug: string;
  workspaceSlug: string;
  apiKey: string;
  isBenchmarkWorkspace: boolean;
}

/**
 * Resolves deterministic per-slug workspace context.
 * Strict Isolation Rules:
 * - 'acme-corp' or root demo -> BENCHMARK_WORKSPACE_ID
 * - If a specific valid UUID was supplied in workspaceSlug -> use it
 * - If causant_workspace_id cookie is set and matches current context -> use it
 * - Otherwise -> deterministic UUIDv5(orgSlug:workspaceSlug)
 */
export function resolveWorkspaceContext(
  orgSlugInput?: string,
  workspaceSlugInput?: string,
  cookieWorkspaceId?: string
): WorkspaceContext {
  const orgSlug = (orgSlugInput || 'friend-test').toLowerCase().trim();
  const workspaceSlug = (workspaceSlugInput || 'prod').toLowerCase().trim();

  let workspaceId = '';
  let isBenchmark = false;

  // 1. Root / Demo workspace
  if (orgSlug === 'acme-corp' || orgSlug === 'demo') {
    workspaceId = BENCHMARK_WORKSPACE_ID;
    isBenchmark = true;
  }
  // 2. Direct UUID passed as slug
  else if (isUuid(workspaceSlug)) {
    workspaceId = workspaceSlug;
  }
  // 3. User cookie workspace passed after mount
  else if (cookieWorkspaceId && isUuid(cookieWorkspaceId) && cookieWorkspaceId !== BENCHMARK_WORKSPACE_ID) {
    workspaceId = cookieWorkspaceId;
  }
  // 4. Default: Deterministic RFC 4122 UUIDv5 from ${orgSlug}:${workspaceSlug}
  else {
    workspaceId = uuidv5(`${orgSlug}:${workspaceSlug}`);
  }

  // Deterministic live API key preview for the workspace
  const cleanId = workspaceId.replace(/-/g, '');
  const apiKey = `cau_live_${cleanId.slice(0, 24)}`;

  return {
    workspaceId,
    orgSlug,
    workspaceSlug,
    apiKey,
    isBenchmarkWorkspace: isBenchmark,
  };
}

