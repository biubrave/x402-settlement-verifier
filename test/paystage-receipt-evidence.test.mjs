import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyX402Http } from "../src/x402-http.mjs";
import { verifyViaFreeApi,FREE_ENDPOINT } from "../examples/free-api-replay.mjs";
import { checkPayStageEvidence } from "../examples/paystage-receipt-evidence.mjs";
const json=p=>JSON.parse(readFileSync(new URL(p,import.meta.url),"utf8"));
const sample=json("../fixtures/conformance-v0.1.0.json"), fixture=json("../fixtures/paystage-live-receipt.json");
const {expected:E,transaction}=sample.fixtures[0].input, expected={...E,asset:sample.provenance.usdcContract};
const reference={network:E.network,txHash:transaction}, zero=["network","txHash","logIndex","blockNumber","boundBy","evidenceKey"];
// No global/network fallback. The actual BIU HTTP transformer and matching logic consume two recorded RPC views.
const ban=()=>{throw Error("Unexpected network access in an offline test")};globalThis.fetch=ban;
async function observation(terms, snap=sample.rpcSnapshot){
  const rpc=async (u,o)=>{assert.ok(snap.providers.includes(u));const {method,params}=JSON.parse(o.body);
    const key=method==="eth_getBlockByNumber"?method+(params[0]==="finalized"?"_finalized":"_tx"):method;
    assert.ok(Object.hasOwn(snap,key));return Response.json({jsonrpc:"2.0",id:1,result:snap[key]});};
  return verifyViaFreeApi(terms,{fetcher:async (u,o)=>{assert.equal(u,FREE_ENDPOINT);assert.equal(o.redirect,"error");
    return Response.json(await verifyX402Http(JSON.parse(o.body),rpc,{log:()=>{},providers:snap.providers}));}});
}
test("official signed fixture: detached six-null pending, zero BIU requests; no mutation",async()=>{
  const original=JSON.stringify(fixture),d=new Date();
  const s=await checkPayStageEvidence({reference:fixture,expected},{verify:ban,now:()=>d});
  assert.equal(s.schema,"paystage.receipt-evidence.v1");assert.equal(s.v,1);assert.equal(s.status,"pending");assert.equal(s.reason,"missing_tx_hash");
  for(const k of zero) assert.equal(s[k],null);assert.equal(s.orderBinding,"unbound");assert.deepEqual(s.scope.proves,[]);
  assert.equal(s.checkedAt,d.toISOString());assert.equal(JSON.stringify(fixture),original);
});
test("positive recorded control: finalized transfer log 37, not 36 or array position 1; no identity/order claim",async()=>{
  const s=await checkPayStageEvidence({reference,expected},{verify:observation});
  assert.equal(s.status,"settled");assert.equal(s.boundBy,"authorization");assert.equal(s.logIndex,37);
  assert.equal(s.blockNumber,76304540);assert.equal(s.evidenceKey,reference.network+":"+transaction+":37");
  assert.equal(s.orderBinding,"unbound");assert.equal(s.scope.proves.length,1);
  for(const secret of [expected.payer,expected.authorizationNonce]) assert.ok(!JSON.stringify(s).toLowerCase().includes(secret.toLowerCase()));
});
test("no nonce: records weaker amount-only binding",async()=>{
  const {authorizationNonce,...e}=expected;const s=await checkPayStageEvidence({reference,expected:e},{verify:observation});
  assert.equal(s.status,"settled");assert.equal(s.boundBy,"amount-only");
});
test("recorded control +1: amount mismatch, no claim of a proved log",async()=>{
  const s=await checkPayStageEvidence({reference,expected:{...expected,amount:"1001"}},{verify:observation});
  assert.equal(s.status,"rejected");assert.equal(s.reason,"observed_amount_mismatch");assert.equal(s.evidenceKey,null);assert.deepEqual(s.scope.proves,[]);
});
test("same transfer log duplicated in synthetic snapshot: ambiguous means pending",async()=>{
  const snap=structuredClone(sample.rpcSnapshot);const l=snap.eth_getTransactionReceipt.logs;snap.eth_getTransactionReceipt.logs=[...l,{...l[1],logIndex:"0x26"}];
  const s=await checkPayStageEvidence({reference,expected},{verify:t=>observation(t,snap)});assert.equal(s.status,"pending");assert.equal(s.evidenceKey,null);
});
for(const [name,mut] of Object.entries({
  "null logIndex": e=>e.logIndex=null,"unsafe logIndex":e=>e.logIndex="0x20000000000000",
  "missing finality":e=>e.finalizedHeight=null,"not finalized":e=>e.finalizedHeight="0",
  "repeated provider":e=>e.providers=[e.providers[0],e.providers[0]], "wrong block hash":e=>e.blockHash="zero",
  "different tx":e=>e.transaction="0x"+"0".repeat(64),"wrong token":e=>e.token=expected.payer,
  "wrong recipient":e=>e.to=expected.payer,"wrong payer":e=>e.from=expected.payTo,"wrong amount":e=>e.amount="999"
})) test(name+" cannot produce a settled sidecar",async()=>{
  const s=await checkPayStageEvidence({reference,expected},{verify:async t=>{const r=await observation(t);mut(r.result.evidence);return r;}});
  assert.equal(s.status,"pending");assert.equal(s.evidenceKey,null);assert.deepEqual(s.scope.proves,[]);
});
test("actual log index zero stays zero, never conflated with null",async()=>{
  const snap=structuredClone(sample.rpcSnapshot);snap.eth_getTransactionReceipt.logs[1].logIndex="0x0";
  const s=await checkPayStageEvidence({reference,expected},{verify:t=>observation(t,snap)});assert.equal(s.status,"settled");assert.equal(s.logIndex,0);
});
test("caller must independently supply valid payment terms; invalid refs do not call API",async()=>{
  let n=0;const verify=()=>{n++;throw Error("not allowed");};
  for(const p of [{reference}, {reference:{...reference,txHash:"bad"},expected},{reference,expected:{...expected,asset:expected.payer}},
      {reference:{...reference,network:"eip155:1"},expected},{reference,expected:{...expected,orderId:"do-not-transmit"}}])
    assert.equal((await checkPayStageEvidence(p,{verify})).status,"pending");
  assert.equal(n,0);
});
test("timeout/invalid envelope/non-observation rejection/redirection do not cause retries",async()=>{
  for(const mode of ["timeout","bad envelope","claim mismatch","contradictory","HTTP 429"]) {
    let calls=0;const s=await checkPayStageEvidence({reference,expected},{verify:async t=>{
      calls++;if(mode==="timeout")throw Error("timeout");
      const o=await observation(t);if(mode==="bad envelope")o.result.fundsMoved=true;
      if(mode==="claim mismatch")Object.assign(o.result,{verdict:"rejected",reason:"Payment response names a different transaction."});
      if(mode==="contradictory")o.result.verdict="contradictory";if(mode==="HTTP 429")o.httpStatus=429; return o;
    }});assert.equal(s.status,"pending");assert.equal(s.evidenceKey,null);assert.equal(calls,1);
  }
});
