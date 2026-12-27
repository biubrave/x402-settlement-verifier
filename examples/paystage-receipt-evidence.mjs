// Optional companion for PayStage #366 (0c301fe58); never add fields to receipt.v1.
import { verifyViaFreeApi } from "./free-api-replay.mjs";
const assets = new Map([
  ["eip155:8453","0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913".toLowerCase()],
  ["eip155:84532","0x036cbd53842c5426634e7929541ec2318f3dcf7e"]
]);
const hash = x => typeof x === "string" && /^0x[0-9a-f]{64}$/i.test(x);
const addr = x => typeof x === "string" && /^0x[0-9a-f]{40}$/i.test(x);
const amount = x => typeof x === "string" && /^[1-9][0-9]{0,77}$/.test(x) && BigInt(x) < 2n**256n;
const lower = x => typeof x === "string" ? x.toLowerCase() : null;
function uint(x) {
  if(typeof x === "number") return Number.isSafeInteger(x) && x >= 0 ? x : null;
  if(typeof x !== "string" || !/^(0x[0-9a-f]+|0|[1-9][0-9]*)$/i.test(x) || x.length>80) return null;
  const n = BigInt(x); return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : null;
}
function hasQuorum(ps) {
  if(!Array.isArray(ps) || ps.length<2) return false;
  try { const hosts=ps.map(p=>{ const u=new URL(p); return u.protocol==="https:" && !u.username && !u.password ? u.hostname.toLowerCase() : null; });
    return hosts.every(Boolean) && new Set(hosts).size>=2; } catch { return false; }
}
const limitations=["that the transfer belongs to a PayStage quote or order","that the service was delivered","that the payer is any particular party"];
const keys=new Set(["network","asset","payTo","amount","payer","authorizationNonce","notBefore","notAfter"]);
/**
 * reference: unsigned {txHash, network?, block?} from a previously checked receipt or independent chain reference.
 * expected: independently supplied payment terms, including native USDC asset address. No wallet/order/receipt transmitted.
 * Only this wrapper's trusted read-only BIU checker should be injected. It returns verifyViaFreeApi's observation.
 */
export async function checkPayStageEvidence({reference,expected}={}, {verify=verifyViaFreeApi,now=()=>new Date()}={}) {
  const base={schema:"paystage.receipt-evidence.v1",v:1,checkedAt:now().toISOString(),status:"pending",
    reason:"missing_tx_hash",network:null,txHash:null,logIndex:null,blockNumber:null,boundBy:null,evidenceKey:null,
    orderBinding:"unbound",scope:{proves:[],doesNotProve:[...limitations]}};
  const pending=reason=>({...base,reason});
  if(reference?.txHash==null) return base;
  if(!hash(reference.txHash)) return pending("invalid_tx_hash");
  const t=expected, tx=reference.txHash.toLowerCase();
  if(!t || Object.keys(t).some(k=>!keys.has(k)) || !assets.has(t.network) || !addr(t.asset) ||
     lower(t.asset)!==assets.get(t.network) || !addr(t.payTo) || !amount(t.amount) ||
     (t.payer!==undefined && !addr(t.payer)) || (t.authorizationNonce!==undefined && (!hash(t.authorizationNonce)||!addr(t.payer))) ||
     [t.notBefore,t.notAfter].some(x=>x!==undefined && !(Number.isSafeInteger(x)&&x>=0)) ||
     (t.notBefore!==undefined && t.notAfter!==undefined && t.notBefore>t.notAfter)) return pending("missing_or_invalid_expected_terms");
  if(reference.network!=null && reference.network!==t.network) return pending("reference_network_mismatch");
  if(reference.block!=null && uint(reference.block)===null) return pending("invalid_reference_block");
  base.network=t.network; base.txHash=tx;
  const {asset:_,...terms}=t;
  let o; try {o=await verify({...terms,transaction:tx});} catch {return pending("verifier_unavailable");}
  const r=o?.result;
  if(o?.httpStatus!==200 || o.status!=="checked" || r?.ok!==true || r.schema!=="biu-x402-settlement/v1" ||
    r.readOnly!==true || r.stored!==false || r.fundsMoved!==false ||
    r.network!==t.network || lower(r.transaction)!==tx) return pending("unusable_verifier_response");
  if(r.verdict==="rejected"){
    // BIU can also reject ambiguous transfers or facilitator metadata; those do not identify a mismatched log.
    const m=typeof r.reason==="string" && /^Transferred (0|[1-9][0-9]{0,77}) units, (less|more) than the expected ([1-9][0-9]{0,77})\.$/.exec(r.reason);
    if(m && m[3]===t.amount && ((m[2]==="less" && BigInt(m[1])<BigInt(t.amount)) ||
        (m[2]==="more" && BigInt(m[1])>BigInt(t.amount)))) return {...base,status:"rejected",reason:"observed_amount_mismatch"};
    return pending("unique_mismatched_transfer_not_established");
  }
  if(r.verdict!=="settled") return pending(["pending","contradictory","unavailable"].includes(r.verdict)? "verifier_"+r.verdict : "unknown_verifier_verdict");
  const e=r.evidence, block=uint(e?.blockNumber), ix=uint(e?.logIndex), fin=uint(e?.finalizedHeight), ts=uint(e?.blockTimestamp);
  if(!e || lower(e.transaction)!==tx || !hash(e.blockHash) || lower(e.token)!==assets.get(t.network) || !addr(e.from) ||
     lower(e.to)!==lower(t.payTo) || (t.payer!==undefined && lower(e.from)!==lower(t.payer)) || e.amount!==t.amount ||
     r.boundBy!==(t.authorizationNonce!==undefined?"authorization":"amount-only") || ix===null || block===null || fin===null ||
     fin<block || !hasQuorum(e.providers) || ts===null || (t.notBefore!==undefined && ts<t.notBefore) || (t.notAfter!==undefined && ts>t.notAfter) ||
     (reference.block!=null && uint(reference.block)!==block)) return pending("incomplete_or_conflicting_evidence");
  return {...base,status:"settled",reason:"finalized_matching_transfer",boundBy:r.boundBy,blockNumber:block,logIndex:ix,
    evidenceKey:t.network+":"+tx+":"+ix,scope:{...base.scope,proves:["The verifier matched the referenced finalized USDC transfer to the supplied payment terms."]}};
}
