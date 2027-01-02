/* Multi-chain Circle USDC chain registry, network normalization, address and
 * URL/SSRF validation helpers, and exact atomic USD conversion utilities.
 * Zero dependencies, read-only, pure ESM. Extracted from the buyer-side x402
 * guard so the guard module stays focused on challenge inspection and the
 * fetch wrapper. This module is cohesive and free of circular dependencies.
 * Works in Node >= 20 and Cloudflare Workers (uses only standard globals). */

/* Official Circle native USDC contract (EVM) or mint (Solana) per CAIP-2 network.
 * EVM entries are matched case-insensitively; Solana entries are case-sensitive base58. */
export const CIRCLE_USDC_BY_NETWORK = Object.freeze({
  "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  "eip155:84532": "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
  "eip155:1": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
  "eip155:10": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
  "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  "solana-mainnet": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  "base": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  "base-sepolia": "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
  "ethereum": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  "mainnet": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  "arbitrum": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
  "arbitrum-one": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
  "optimism": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
  "op-mainnet": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
  "polygon": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
  "polygon-pos": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
  "solana": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
});

/* Aliases include x402 v1 short names. Note: the Solana CAIP-2 id is case-sensitive. */
export const NETWORK_ALIASES = Object.freeze({
  "base": "eip155:8453",
  "base-sepolia": "eip155:84532",
  "ethereum": "eip155:1",
  "mainnet": "eip155:1",
  "arbitrum": "eip155:42161",
  "arbitrum-one": "eip155:42161",
  "optimism": "eip155:10",
  "op-mainnet": "eip155:10",
  "polygon": "eip155:137",
  "polygon-pos": "eip155:137",
  "solana": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  "solana-mainnet": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
});
export const CANONICAL_NETWORKS = Object.freeze([
  "eip155:8453", "eip155:84532", "eip155:1", "eip155:42161", "eip155:10", "eip155:137",
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
]);
export const ADDR = /^0x[0-9a-fA-F]{40}$/;
export const ATOMIC = /^[0-9]{1,78}$/;
export const USD = /^[0-9]{1,18}(\.[0-9]{1,6})?$/;
export const ZERO_ADDR = "0x" + "0".repeat(40);

/* Base58 (Bitcoin alphabet) -> byte array, or null if invalid. Zero dependencies. */
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_INDEX = (() => {
  const map = new Map();
  for (let i = 0; i < BASE58_ALPHABET.length; i++) map.set(BASE58_ALPHABET[i], i);
  return map;
})();

function decodeBase58(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 64) return null;
  let num = 0n;
  for (const ch of value) {
    const digit = BASE58_INDEX.get(ch);
    if (digit === undefined) return null;
    num = num * 58n + BigInt(digit);
  }
  let body = [];
  if (num > 0n) {
    let hex = num.toString(16);
    if (hex.length % 2) hex = "0" + hex;
    for (let i = 0; i < hex.length; i += 2) body.push(parseInt(hex.slice(i, i + 2), 16));
  }
  let leadingZeros = 0;
  while (leadingZeros < value.length && value[leadingZeros] === "1") leadingZeros++;
  return [...new Array(leadingZeros).fill(0), ...body];
}

/* A Solana address is a base58-encoded 32-byte public key, not all-zero. Case-sensitive. */
export function isValidSolanaAddress(value) {
  if (typeof value !== "string") return false;
  const bytes = decodeBase58(value);
  if (!bytes || bytes.length !== 32) return false;
  return bytes.some(b => b !== 0);
}

export const isSolanaNetwork = network => typeof network === "string" && network.startsWith("solana:");
/* Normalize a payTo for comparison on the given network: EVM addresses lower-case,
 * Solana base58 preserves case. */
export const payToKey = (network, value) => isSolanaNetwork(network) ? value : lower(value);

export const lower = v => typeof v === "string" ? v.toLowerCase() : "";

/* Normalize a CAIP-2 id or v1 short name to the canonical CAIP-2 id. */
export function canonicalNetwork(value) {
  if (typeof value !== "string") return null;
  const key = NETWORK_ALIASES[value] ?? value;
  return CANONICAL_NETWORKS.includes(key) ? key : null;
}

export function usdcFor(network) {
  const key = NETWORK_ALIASES[network] ?? network;
  if (!CANONICAL_NETWORKS.includes(key)) return null;
  const asset = CIRCLE_USDC_BY_NETWORK[key];
  if (typeof asset !== "string") return null;
  if (isSolanaNetwork(key)) return isValidSolanaAddress(asset) ? asset : null;
  return ADDR.test(asset) ? asset.toLowerCase() : null;
}

/* Parse a USDC USD amount (number or string) into 6-decimal atomic units as BigInt.
 * String-based decimal shifting only: no floating point multiplication. Returns
 * null for anything invalid so the caller can fail closed. */
export function usdToAtomic(value) {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value <= 0) return null;
    value = String(value);
  }
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (!USD.test(text)) return null;
  const [whole, frac = ""] = text.split(".");
  const padded = (frac + "000000").slice(0, 6);
  const atomic = BigInt(whole) * 1000000n + BigInt(padded || "0");
  return atomic > 0n ? atomic : null;
}

/* Resolve the policy's mandatory spend cap to atomic units (BigInt), or null if invalid/missing. */
export function resolveSpendCap(policy) {
  const hasAtomic = policy.maxAmountAtomic !== undefined && policy.maxAmountAtomic !== null;
  const hasUsd = policy.maxAmountUsd !== undefined && policy.maxAmountUsd !== null;
  if (!hasAtomic && !hasUsd) return { missing: true, cap: null };
  let cap = null;
  if (hasAtomic) {
    const raw = policy.maxAmountAtomic;
    let text;
    if (typeof raw === "bigint") text = raw.toString();
    else if (typeof raw === "number" && Number.isSafeInteger(raw)) text = String(raw);
    else if (typeof raw === "string") text = raw.trim();
    else return { missing: false, cap: null };
    if (!ATOMIC.test(text)) return { missing: false, cap: null };
    cap = BigInt(text);
  }
  if (hasUsd) {
    const usd = usdToAtomic(policy.maxAmountUsd);
    if (usd === null) return { missing: false, cap: null };
    if (cap === null || usd < cap) cap = usd;
  }
  if (cap === null || cap <= 0n) return { missing: false, cap: null };
  return { missing: false, cap };
}

/* ---------- URL safety (anti-SSRF) ---------- */

function parseIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some(n => n > 255)) return null;
  return parts;
}

function isBlockedIpv4([a, b]) {
  if (a === 0) return true;                 // 0.0.0.0/8
  if (a === 10) return true;                // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true;               // loopback
  if (a === 169 && b === 254) return true;  // link-local (cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12
  if (a === 192 && b === 168) return true;  // 192.168.0.0/16
  if (a >= 224) return true;                // multicast / reserved / broadcast
  return false;
}

export function isLoopbackHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost") return true;
  const v4 = parseIpv4(h);
  if (v4) return v4[0] === 127;
  return h === "::1" || h === "0:0:0:0:0:0:0:1";
}

export function isUnsafeHost(hostname, { allowLoopback = false } = {}) {
  const raw = hostname.toLowerCase();
  const h = raw.replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost")) return !allowLoopback;
  if (h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h === "metadata.google.internal") return true;
  if (h === "::1" || h === "0:0:0:0:0:0:0:1" || h === "::") return !allowLoopback;
  if (h.includes(":")) {
    // IPv6 only: unique-local fc00::/7, link-local fe80::/10, IPv4-mapped ::ffff:0:0/96.
    if (h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
    if (h.startsWith("::ffff:")) return true;
  }
  const v4 = parseIpv4(h);
  if (v4) {
    if (v4[0] === 127) return !allowLoopback;
    return isBlockedIpv4(v4);
  }
  return false;
}

export function checkUrl(input, policy) {
  let rawUrl;
  if (typeof input === "string" || input instanceof URL) rawUrl = String(input);
  else if (input && typeof input === "object" && typeof input.url === "string") rawUrl = input.url;
  else return { ok: false, code: "UNSAFE_URL", message: "Request has no URL." };
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, code: "UNSAFE_URL", message: "Request URL is not valid." };
  }
  const allowLoopback = policy.allowHttpLocalhost === true && url.protocol === "http:";
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return { ok: false, code: "UNSAFE_URL", message: `URL scheme ${url.protocol} is not allowed; use https.` };
  }
  if (url.protocol === "http:") {
    if (!(policy.allowHttpLocalhost === true && isLoopbackHost(url.hostname))) {
      return { ok: false, code: "UNSAFE_URL", message: "Non-HTTPS URLs are blocked unless allowHttpLocalhost is set for a loopback host." };
    }
  }
  if (isUnsafeHost(url.hostname, { allowLoopback })) {
    return { ok: false, code: "UNSAFE_URL", message: `Host ${url.hostname} is a loopback/private/link-local/internal address.` };
  }
  return { ok: true, url };
}
