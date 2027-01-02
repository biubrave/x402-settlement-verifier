import test from "node:test";
import assert from "node:assert/strict";
import {verifySettlement,decodePaymentResponse,normalizeExpectation,normalizeProviderPool,
  NETWORKS,TRANSFER_TOPIC,AUTHORIZATION_USED_TOPIC,USER_AGENT}
  from "../src/x402-settlement.mjs";

const NET="eip155:84532";
const POOL=NETWORKS[NET].providers;
const USDC=NETWORKS[NET].usdc;
const HASH="0x"+"ab".repeat(32);
const BLOCK_HASH="0x"+"cd".repeat(32);
const PAYER="0x"+"11".repeat(20);
const PAY_TO="0x000000000000000000000000000000000000dEaD";
const pad=a=>"0x"+"0".repeat(24)+a.slice(2).toLowerCase();
const hex=n=>"0x"+BigInt(n).toString(16);
const NOW=Math.floor(Date.now()/1000);
const expected={network:NET,payTo:PAY_TO,amount:"1000"};
const header=obj=>Buffer.from(JSON.stringify(obj)).toString("base64");
const silent=()=>{};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

function transferLog({token=USDC,from=PAYER,to=PAY_TO,amount=1000,
  transactionHash=HASH,blockHash=BLOCK_HASH}={}){
  return {address:token,topics:[TRANSFER_TOPIC,pad(from),pad(to)],
    data:"0x"+BigInt(amount).toString(16).padStart(64,"0"),
    transactionHash,blockHash,logIndex:"0x0",removed:false};
}

const NONCE="0x"+"7a".repeat(32);

function authorizationUsedLog({token=USDC,from=PAYER,nonce=NONCE,
  transactionHash=HASH,blockHash=BLOCK_HASH}={}){
  return {address:token,topics:[AUTHORIZATION_USED_TOPIC,pad(from),nonce],
    data:"0x",transactionHash,blockHash,logIndex:"0x0",removed:false};
}

/* One provider's view of the chain. */
function node({chainId=84532,mined=true,height=100,finalized=200,status="0x1",
  logs=[transferLog()],timestamp=NOW-600,fail=false,failStatus=503,hang=false,
  delayMs=0,failFirst=false}={}){
  return {chainId,mined,height,finalized,status,logs,timestamp,fail,failStatus,hang,delayMs,failFirst};
}

function fetcherFor(nodes,{defaultNode=null}={}){
  const calls=[];
  const providerAttempts={};
  const fetcher=async(url,init)=>{
    const {method,params}=JSON.parse(init.body);
    calls.push({url,method,headers:init.headers,redirect:init.redirect,credentials:init.credentials,cache:init.cache});
    if(method==="eth_chainId")providerAttempts[url]=(providerAttempts[url]||0)+1;
    const attempt=providerAttempts[url]||0;
    let n=nodes[url]??defaultNode;
    if(!n)return {ok:false,status:503,json:async()=>({})};
    if(typeof n==="function")n=n(attempt,method);
    if(n.hang)return new Promise(()=>{});
    if(n.delayMs)await sleep(n.delayMs);
    if(n.fail||(n.failFirst&&attempt===1))
      return {ok:false,status:n.failStatus,json:async()=>({})};
    let result;
    switch(method){
      case "eth_chainId":result=hex(n.chainId);break;
      case "eth_getTransactionByHash":
        result=n.mined?{hash:HASH,blockHash:BLOCK_HASH,blockNumber:hex(n.height)}:null;break;
      case "eth_getTransactionReceipt":
        result=n.mined?{transactionHash:HASH,blockHash:BLOCK_HASH,blockNumber:hex(n.height),
          status:n.status,logs:n.logs}:null;break;
      case "eth_getBlockByNumber":
        result=params[0]==="finalized"?{number:hex(n.finalized),hash:BLOCK_HASH}
          :{hash:BLOCK_HASH,number:hex(n.height),timestamp:hex(n.timestamp)};break;
      default:throw new Error("unexpected "+method);
    }
    return {ok:true,status:200,json:async()=>({jsonrpc:"2.0",id:1,result})};
  };
  return {fetcher,calls,providerAttempts};
}

const allNodes=opts=>fetcherFor({}, {defaultNode:node(opts)});

test("settled: first two agreeing providers form the quorum; request carries UA and no redirects",async()=>{
  const {fetcher,calls}=allNodes();
  const logs=[];
  const r=await verifySettlement({expected,transaction:HASH},{fetcher,log:line=>logs.push(JSON.parse(line))});
  assert.equal(r.verdict,"settled");
  assert.equal(r.boundBy,"amount-only","settled without authorizationNonce is bound by exact amount only");
  assert.equal(r.reason,"Finalized Circle USDC transfer matches the expected payment.");
  assert.equal(r.evidence.amount,"1000");
  assert.equal(r.evidence.to,PAY_TO.toLowerCase());
  assert.equal(r.evidence.from,PAYER);
  assert.equal(r.evidence.finalizedHeight,"200");
  assert.equal(r.readOnly,true);
  assert.equal(r.stored,false);
  assert.equal(r.facilitatorClaimContradicted,false);
  assert.deepEqual(r.evidence.providers,[POOL[0],POOL[1]]);
  assert.equal(new Set(r.evidence.providers.map(u=>new URL(u).hostname)).size,2);
  assert.equal(calls.every(c=>c.headers["user-agent"]===USER_AGENT),true);
  assert.equal(calls.every(c=>c.redirect==="error"&&c.credentials==="omit"&&c.cache==="no-store"),true);
  assert.equal(calls.length,15,"three concurrent provider attempts x five RPC calls");
  assert.equal(logs.length,1);
  assert.equal(logs[0].event,"x402_verify");
  assert.equal(logs[0].transport,"library");
  assert.equal(logs[0].verdict,"settled");
  assert.equal(logs[0].boundBy,"amount-only");
  assert.equal(logs[0].network,NET);
  assert.equal(logs[0].transaction,HASH);
  assert.equal(logs[0].attempts,3);
  assert.deepEqual(logs[0].quorum,[POOL[0],POOL[1]]);
  assert.equal(logs[0].providers.length,POOL.length);
  assert.equal(logs[0].providers.filter(p=>p.outcome==="ok").length>=2,true);
  assert.equal(logs[0].providers[0].host,new URL(POOL[0]).hostname);
  assert.equal(Number.isFinite(logs[0].elapsedMs),true);
});

test("pending: mined but not finalized, or not mined yet",async()=>{
  let r=await verifySettlement({expected,transaction:HASH},{fetcher:allNodes({finalized:99}).fetcher,log:silent});
  assert.equal(r.verdict,"pending");
  assert.equal(r.reason,"Included in block #100 but not finalized yet; timing depends on the network.");
  r=await verifySettlement({expected,transaction:HASH},{fetcher:allNodes({mined:false}).fetcher,log:silent});
  assert.equal(r.verdict,"pending");
  assert.equal(r.reason,"Transaction not found or not yet mined.");
});

test("rejected: amount too low, and facilitator success claim is flagged as contradicted",async()=>{
  const {fetcher}=allNodes({logs:[transferLog({amount:999})]});
  const paymentResponse=header({success:true,transaction:HASH,network:NET,payer:PAYER});
  const logs=[];
  const r=await verifySettlement({expected,paymentResponse},{fetcher,log:line=>logs.push(line)});
  assert.equal(r.verdict,"rejected");
  assert.equal(r.boundBy,undefined,"boundBy is only present on settled results");
  assert.equal(r.reason,"Transferred 999 units, less than the expected 1000.");
  assert.equal(r.facilitatorClaimedSuccess,true);
  assert.equal(r.facilitatorClaimContradicted,true);
  assert.equal(logs[0].includes(paymentResponse),false,"log must not contain the payment response header");
  assert.equal(logs[0].includes(PAY_TO),false,"log must not contain the request body");
});

test("rejected: amount higher than expected (exact match required for the exact scheme)",async()=>{
  const {fetcher}=allNodes({logs:[transferLog({amount:1001})]});
  const r=await verifySettlement({expected,transaction:HASH},{fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  assert.equal(r.reason,"Transferred 1001 units, more than the expected 1000.");
});

test("rejected: look-alike token contract is ignored",async()=>{
  const fake="0x"+"22".repeat(20);
  const {fetcher}=allNodes({logs:[transferLog({token:fake})]});
  const r=await verifySettlement({expected,transaction:HASH},{fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  assert.match(r.reason,/No Circle USDC transfer/);
});

test("rejected: wrong recipient, or reverted transaction",async()=>{
  let r=await verifySettlement({expected,transaction:HASH},
    {fetcher:allNodes({logs:[transferLog({to:"0x"+"33".repeat(20)})]}).fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  r=await verifySettlement({expected,transaction:HASH},{fetcher:allNodes({status:"0x0"}).fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  assert.match(r.reason,/reverted/);
});

test("unavailable: fewer than two providers succeed, or every provider is on the wrong chain",async()=>{
  let f=fetcherFor({[POOL[0]]:node()},{defaultNode:node({fail:true})});
  let r=await verifySettlement({expected,transaction:HASH},{fetcher:f.fetcher,log:silent});
  assert.equal(r.verdict,"unavailable");
  assert.equal(r.reason,"Two-node verification unavailable right now; try again.");
  assert.equal(r.readOnly,true);
  f=allNodes({chainId:8453});
  r=await verifySettlement({expected,transaction:HASH},{fetcher:f.fetcher,log:silent});
  assert.equal(r.verdict,"unavailable");
});

test("unavailable: a wrong-chain provider is disqualified while two others still settle",async()=>{
  const {fetcher}=fetcherFor({[POOL[0]]:node({chainId:8453})},{defaultNode:node()});
  const r=await verifySettlement({expected,transaction:HASH},{fetcher,log:silent});
  assert.equal(r.verdict,"settled");
  assert.equal(r.evidence.providers.includes(POOL[0]),false);
});

test("contradictory: disagreeing quorum returns at once with per-provider observations and no further providers are consulted",async()=>{
  const {fetcher,calls}=fetcherFor({
    [POOL[0]]:node({finalized:99}),
    [POOL[1]]:node()
  },{defaultNode:node()});
  const r=await verifySettlement({expected,transaction:HASH},{fetcher,log:silent});
  assert.equal(r.verdict,"contradictory");
  assert.equal(r.reason,"Independent nodes disagree; try again.");
  assert.deepEqual(r.observations,[
    {provider:POOL[0],verdict:"pending"},
    {provider:POOL[1],verdict:"settled"},
    {provider:POOL[2],verdict:"settled"}
  ]);
  assert.equal(r.evidence,undefined);
  const called=new Set(calls.map(c=>c.url));
  assert.equal(called.has(POOL[3]),false);
  assert.equal(called.has(POOL[4]),false);
});

test("unavailable: matching transfer log hashes must agree with its receipt",async()=>{
  const wrongTx="0x"+"ee".repeat(32),wrongBlock="0x"+"ef".repeat(32);
  for(const mismatch of [{transactionHash:wrongTx},{blockHash:wrongBlock}]){
    const f=allNodes({logs:[transferLog(mismatch)]});
    const r=await verifySettlement({expected,transaction:HASH},{fetcher:f.fetcher,log:silent});
    assert.equal(r.verdict,"unavailable");
    assert.equal(r.readOnly,true);
  }
});

test("failover: a failing provider is skipped and the next one completes the quorum",async()=>{
  const {fetcher,providerAttempts}=fetcherFor({[POOL[0]]:node({fail:true})},{defaultNode:node()});
  const r=await verifySettlement({expected,transaction:HASH},{fetcher,log:silent});
  assert.equal(r.verdict,"settled");
  assert.equal(r.evidence.providers.includes(POOL[0]),false);
  assert.equal(r.evidence.providers.length,2);
  assert.equal(providerAttempts[POOL[0]],1,"no retry is needed once two other providers agree");
});

test("retry: a provider that fails its first attempt can still join the quorum",async()=>{
  const {fetcher,providerAttempts}=fetcherFor({
    [POOL[0]]:node({failFirst:true}),
    [POOL[1]]:node()
  });
  const r=await verifySettlement({expected,transaction:HASH},
    {fetcher,providers:[POOL[0],POOL[1]],log:silent});
  assert.equal(r.verdict,"settled");
  assert.deepEqual(r.evidence.providers,[POOL[0],POOL[1]]);
  assert.equal(providerAttempts[POOL[0]],2);
  assert.equal(providerAttempts[POOL[1]],1);
});

test("time budget: hanging providers end as unavailable within the budget",async()=>{
  const {fetcher}=allNodes({hang:true});
  const t0=Date.now();
  const r=await verifySettlement({expected,transaction:HASH},
    {fetcher,budgetMs:120,timeoutMs:5000,log:silent});
  assert.equal(r.verdict,"unavailable");
  assert.ok(Date.now()-t0<2000,"budget must bound the whole verification");
});

test("provider pool: at least two distinct hostnames, no duplicates, validated before any RPC call",async()=>{
  assert.deepEqual(normalizeProviderPool([POOL[0],POOL[1],POOL[2]]),[POOL[0],POOL[1],POOL[2]]);
  assert.throws(()=>normalizeProviderPool([POOL[0]]),/At least two distinct RPC providers/);
  assert.throws(()=>normalizeProviderPool([POOL[0],POOL[0]]),/Duplicate RPC provider hostname/);
  assert.throws(()=>normalizeProviderPool([POOL[1],"https://base-sepolia-rpc.publicnode.com/other"]),
    /Duplicate RPC provider hostname/);
  assert.throws(()=>normalizeProviderPool(["https://example.org/a","https://EXAMPLE.org./b"]),
    /Duplicate RPC provider hostname/);
  assert.throws(()=>normalizeProviderPool([POOL[0],"not a url"]),/Invalid RPC provider URL/);
  assert.throws(()=>normalizeProviderPool([POOL[0],"https://user:pass@example.org"]),/credentials/);
  const f=allNodes();
  await assert.rejects(
    verifySettlement({expected,transaction:HASH},{fetcher:f.fetcher,providers:[POOL[0],POOL[0]],log:silent}),
    /Duplicate RPC provider hostname/
  );
  assert.equal(f.calls.length,0);
});

test("audit regressions: malformed from topic, log block mismatch, canonical logIndex, and 3-way concurrent disagreement",async()=>{
  // 1. Malformed from topic (dirty upper bytes) must not settle when payer is omitted
  const badFromLog={...transferLog(),topics:[TRANSFER_TOPIC,"0x"+"ff".repeat(12)+PAYER.slice(2),pad(PAY_TO)]};
  let r=await verifySettlement({expected,transaction:HASH},{fetcher:allNodes({logs:[badFromLog]}).fetcher,log:silent});
  assert.equal(r.verdict,"unavailable");

  // 2. Log blockNumber mismatch must not settle
  const badBlockNumLog={...transferLog(),blockNumber:hex(101)};
  r=await verifySettlement({expected,transaction:HASH},{fetcher:allNodes({logs:[badBlockNumLog]}).fetcher,log:silent});
  assert.equal(r.verdict,"unavailable");

  // 3. Equivalent logIndex hex formats ("0x0A" vs "0xa") agree and normalize to "0xa"
  const logUpper={...transferLog(),logIndex:"0x0A"};
  const logLower={...transferLog(),logIndex:"0xa"};
  const fCase=fetcherFor({[POOL[0]]:node({logs:[logUpper]}),[POOL[1]]:node({logs:[logLower]})});
  r=await verifySettlement({expected,transaction:HASH},{fetcher:fCase.fetcher,providers:[POOL[0],POOL[1]],log:silent});
  assert.equal(r.verdict,"settled");
  assert.equal(r.evidence.logIndex,"0xa");

  // 4. Contradictory 3rd concurrent provider completing in the same batch must not be ignored
  const f3=fetcherFor({
    [POOL[0]]:node(),
    [POOL[1]]:node(),
    [POOL[2]]:node({status:"0x0"})
  },{defaultNode:node()});
  r=await verifySettlement({expected,transaction:HASH},{fetcher:f3.fetcher,log:silent});
  assert.equal(r.verdict,"contradictory");
  assert.equal(r.reason,"Independent nodes disagree; try again.");
  assert.deepEqual(r.observations.map(o=>o.verdict),["settled","settled","rejected"]);

  // 5. Cancelled in-flight provider records accurate attempt count in structured logs
  const logs=[];
  const fCancel=fetcherFor({
    [POOL[0]]:node(),
    [POOL[1]]:node(),
    [POOL[2]]:node({hang:true})
  });
  r=await verifySettlement({expected,transaction:HASH},{fetcher:fCancel.fetcher,providers:[POOL[0],POOL[1],POOL[2]],log:line=>logs.push(JSON.parse(line))});
  assert.equal(r.verdict,"settled");
  assert.equal(logs[0].providers[2].outcome,"cancelled");
  assert.equal(logs[0].providers[2].attempts,1);
});

test("rejected before any RPC call: payment response network or payer mismatch",async()=>{
  const {fetcher,calls}=allNodes();
  const logs=[];
  let r=await verifySettlement({expected,
    paymentResponse:header({success:true,transaction:HASH,network:"eip155:8453"})},{fetcher,log:line=>logs.push(JSON.parse(line))});
  assert.equal(r.verdict,"rejected");
  assert.equal(r.reason,"Payment response network does not match the expected network.");
  assert.equal(r.facilitatorClaimContradicted,true);
  r=await verifySettlement({expected:{...expected,payer:PAYER},
    paymentResponse:header({success:true,transaction:HASH,network:"base-sepolia",payer:"0x"+"44".repeat(20)})},{fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  assert.equal(calls.length,0);
  assert.equal(logs[0].attempts,0);
  assert.deepEqual(logs[0].providers,[]);
  assert.deepEqual(logs[0].quorum,[]);
});

test("authorizationNonce: optional EIP-3009 AuthorizationUsed binding must match sender and nonce",async()=>{
  const withNonce={...expected,payer:PAYER,authorizationNonce:NONCE};
  // Matching AuthorizationUsed event from the transfer sender settles and is bound by the named authorization.
  let f=allNodes({logs:[authorizationUsedLog(),transferLog()]});
  let logs=[];
  let r=await verifySettlement({expected:withNonce,transaction:HASH},{fetcher:f.fetcher,log:line=>logs.push(JSON.parse(line))});
  assert.equal(r.verdict,"settled");
  assert.equal(r.boundBy,"authorization");
  assert.equal(logs[0].boundBy,"authorization");
  assert.equal(r.evidence.amount,"1000");
  // Uppercase hex nonce is canonicalized before comparison.
  r=await verifySettlement({expected:{...withNonce,authorizationNonce:NONCE.toUpperCase().replace("0X","0x")},transaction:HASH},{fetcher:f.fetcher,log:silent});
  assert.equal(r.verdict,"settled");
  // Missing AuthorizationUsed event is rejected.
  f=allNodes({logs:[transferLog()]});
  r=await verifySettlement({expected:withNonce,transaction:HASH},{fetcher:f.fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  assert.match(r.reason,/AuthorizationUsed/);
  // Different nonce is rejected.
  f=allNodes({logs:[authorizationUsedLog({nonce:"0x"+"7b".repeat(32)}),transferLog()]});
  r=await verifySettlement({expected:withNonce,transaction:HASH},{fetcher:f.fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  // AuthorizationUsed from a different authorizer is rejected.
  f=allNodes({logs:[authorizationUsedLog({from:"0x"+"44".repeat(20)}),transferLog()]});
  r=await verifySettlement({expected:withNonce,transaction:HASH},{fetcher:f.fetcher,log:silent});
  assert.equal(r.verdict,"rejected");
  // Without authorizationNonce the extra event is ignored (backward compatible).
  r=await verifySettlement({expected,transaction:HASH},{fetcher:allNodes({logs:[authorizationUsedLog(),transferLog()]}).fetcher,log:silent});
  assert.equal(r.verdict,"settled");
  assert.throws(()=>normalizeExpectation({...expected,authorizationNonce:"0x1234"}),/authorizationNonce/);
});

test("input validation and header decoding",async()=>{
  assert.throws(()=>normalizeExpectation({...expected,network:"eip155:999999"}),/Unsupported network/);
  assert.throws(()=>normalizeExpectation({...expected,amount:"0.001"}),/atomic units/);
  assert.throws(()=>normalizeExpectation({...expected,payTo:"0x123"}),/payTo/);
  assert.throws(()=>decodePaymentResponse("not base64!!"),/base64 JSON/);
  const d=decodePaymentResponse(header({success:false,errorReason:"insufficient_funds"}));
  assert.equal(d.success,false);
  assert.equal(d.errorReason,"insufficient_funds");
  await assert.rejects(verifySettlement({expected,transaction:"0x1234"},{fetcher:allNodes().fetcher,log:silent}),/transaction hash/);
  await assert.rejects(verifySettlement({expected},{fetcher:allNodes().fetcher,log:silent}),/Missing transaction/);
});

test("multi-chain EVM Circle-native USDC: Polygon, Arbitrum, Optimism and Ethereum settle and reject bridged USDC.e",async()=>{
  const chains=[
    ["eip155:137","polygon",137,"0x3c499c542cef5e3811e1192ce70d8cc03d5c3359","0x2791bca1f2de4661ed88a30c99a7a9449aa84174"],
    ["eip155:42161","arbitrum",42161,"0xaf88d065e77c8cc2239327c5edb3a432268e5831","0xff970a61a04b1ca14834a43f5de4533ebddb5cc8"],
    ["eip155:10","optimism",10,"0x0b2c639c533813f4aa9d7837caf62653d097ff85","0x7f5c764cbc14f9669b88837ca1490cca17c31607"],
    ["eip155:1","ethereum",1,"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48","0xdac17f958d2ee523a2206206994597c13d831ec7"]
  ];
  for(const [caip2,alias,chainIdNum,nativeUsdc,bridgedOrOther] of chains){
    assert.equal(normalizeExpectation({...expected,network:alias}).network,caip2);
    const nativeLog=transferLog({token:nativeUsdc});
    const authLog=authorizationUsedLog({token:nativeUsdc});
    const okNode=node({chainId:chainIdNum,logs:[authLog,nativeLog]});
    const pool=NETWORKS[caip2].providers;
    const f=fetcherFor({[pool[0]]:okNode,[pool[1]]:okNode});
    const settled=await verifySettlement({expected:{...expected,network:alias,authorizationNonce:NONCE},transaction:HASH},{fetcher:f.fetcher,log:silent});
    assert.equal(settled.verdict,"settled",caip2);
    assert.equal(settled.network,caip2);
    assert.equal(settled.boundBy,"authorization");
    assert.equal(settled.evidence.token,nativeUsdc);

    // Bridged USDC.e / other ERC-20 MUST be rejected on every chain.
    const bridgedNode=node({chainId:chainIdNum,logs:[transferLog({token:bridgedOrOther})]});
    const fBridged=fetcherFor({[pool[0]]:bridgedNode,[pool[1]]:bridgedNode});
    const rej=await verifySettlement({expected:{...expected,network:caip2},transaction:HASH},{fetcher:fBridged.fetcher,log:silent});
    assert.equal(rej.verdict,"rejected",caip2+" bridged");

    // Wrong chainId RPC node MUST be disqualified (unavailable).
    const wrongChainNode=node({chainId:8453,logs:[nativeLog]});
    const fWrong=fetcherFor({[pool[0]]:wrongChainNode,[pool[1]]:wrongChainNode});
    const unavail=await verifySettlement({expected:{...expected,network:caip2},transaction:HASH},{fetcher:fWrong.fetcher,providers:[pool[0],pool[1]],log:silent});
    assert.equal(unavail.verdict,"unavailable",caip2+" wrong chainId");
  }
});
