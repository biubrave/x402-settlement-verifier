/* x402 settlement verifier. Read-only: checks that an x402 payment really settled
 * as a finalized Circle-native USDC transfer on Base, Base Sepolia, Polygon PoS,
 * Arbitrum One, OP Mainnet or Ethereum, using a pool of independent public RPC
 * providers. Holds no keys, moves no funds, stores nothing. */

export const TRANSFER_TOPIC="0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
/* Circle USDC (FiatTokenV2) AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce). */
export const AUTHORIZATION_USED_TOPIC="0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
export const USER_AGENT="BIU.BRAVE-x402-verifier/1.0";

/* Each network has a pool of keyless public RPC providers. A verdict needs a quorum
 * of two distinct-hostname providers that complete successfully and agree. The pool
 * order is the order in which providers are tried; extra providers are only contacted
 * until two successes exist (or the attempt/time budget runs out). */
export const NETWORKS=Object.freeze({
  "eip155:8453":Object.freeze({
    name:"Base",chainId:8453n,
    usdc:"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    providers:Object.freeze([
      "https://mainnet.base.org",
      "https://base-rpc.publicnode.com",
      "https://base.drpc.org",
      "https://gateway.tenderly.co/public/base",
      "https://base.api.pocket.network",
      "https://8453.rpc.thirdweb.com"
    ])
  }),
  "eip155:84532":Object.freeze({
    name:"Base Sepolia",chainId:84532n,
    usdc:"0x036cbd53842c5426634e7929541ec2318f3dcf7e",
    providers:Object.freeze([
      "https://sepolia.base.org",
      "https://base-sepolia-rpc.publicnode.com",
      "https://base-sepolia.gateway.tenderly.co",
      "https://84532.rpc.thirdweb.com",
      "https://base-sepolia-testnet.api.pocket.network"
    ])
  }),
  "eip155:137":Object.freeze({
    name:"Polygon PoS",chainId:137n,
    usdc:"0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
    providers:Object.freeze([
      "https://polygon-bor-rpc.publicnode.com",
      "https://polygon.drpc.org",
      "https://polygon.gateway.tenderly.co",
      "https://137.rpc.thirdweb.com"
    ])
  }),
  "eip155:42161":Object.freeze({
    name:"Arbitrum One",chainId:42161n,
    usdc:"0xaf88d065e77c8cc2239327c5edb3a432268e5831",
    providers:Object.freeze([
      "https://arb1.arbitrum.io/rpc",
      "https://arbitrum-one.public.blastapi.io",
      "https://rpc.nodeflare.app/arb/public",
      "https://public-arb-mainnet.fastnode.io",
      "https://arbitrum.drpc.org"
    ])
  }),
  "eip155:10":Object.freeze({
    name:"OP Mainnet",chainId:10n,
    usdc:"0x0b2c639c533813f4aa9d7837caf62653d097ff85",
    providers:Object.freeze([
      "https://mainnet.optimism.io",
      "https://public-op-mainnet.fastnode.io",
      "https://optimism.gateway.tenderly.co",
      "https://optimism.drpc.org"
    ])
  }),
  "eip155:1":Object.freeze({
    name:"Ethereum",chainId:1n,
    usdc:"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    providers:Object.freeze([
      "https://ethereum-rpc.publicnode.com",
      "https://eth.drpc.org",
      "https://mainnet.gateway.tenderly.co",
      "https://1.rpc.thirdweb.com"
    ])
  })
});
/* x402 v1 used short names; v2 uses CAIP-2. Accept both. */
const ALIASES=Object.freeze({
  "base":"eip155:8453",
  "base-sepolia":"eip155:84532",
  "polygon":"eip155:137",
  "polygon-pos":"eip155:137",
  "arbitrum":"eip155:42161",
  "arbitrum-one":"eip155:42161",
  "optimism":"eip155:10",
  "op-mainnet":"eip155:10",
  "ethereum":"eip155:1",
  "mainnet":"eip155:1"
});

const ADDR=/^0x[0-9a-fA-F]{40}$/;
const HASH=/^0x[0-9a-fA-F]{64}$/;
const DATA32=/^0x[0-9a-fA-F]{64}$/;
const HEX=/^0x[0-9a-fA-F]+$/;
const UNITS=/^[1-9][0-9]{0,17}$/;

const QUORUM=2;
const DEFAULT_LIMITS=Object.freeze({
  timeoutMs:8000,          // per RPC call
  budgetMs:15000,          // whole verification, including retries
  concurrency:3,           // provider attempts in flight at once
  maxAttempts:8,           // <= 40 observation calls, plus up to two common-finality lookups
  maxAttemptsPerProvider:2 // one bounded retry per provider
});
const SETTLED_REASON="Finalized Circle USDC transfer matches the expected payment.";
const UNAVAILABLE_REASON="Two-node verification unavailable right now; try again.";
const DISAGREE_REASON="Independent nodes disagree; try again.";
const DIFFERENT_DATA_REASON="Independent nodes returned different transfer data.";

function lower(v){return typeof v==="string"?v.toLowerCase():"";}
function address(v,label){
  if(typeof v!=="string"||!ADDR.test(v))throw new Error("Invalid "+label+" address.");
  return v.toLowerCase();
}
function txHash(v){
  if(typeof v!=="string"||!HASH.test(v))throw new Error("Invalid transaction hash.");
  return v.toLowerCase();
}
function quantity(hex,label){
  if(typeof hex!=="string"||!HEX.test(hex))throw new Error("Bad RPC "+label);
  return BigInt(hex);
}
function blockIdentity(block,label){
  if(typeof block?.hash!=="string"||!HASH.test(block.hash)||/^0x0{64}$/i.test(block.hash))
    throw new RpcFailure("finality","Invalid RPC "+label+" hash");
  return {height:quantity(block.number,label+" height"),hash:lower(block.hash)};
}
function topicAddress(t){
  return DATA32.test(t||"")&&t.slice(2,26)==="0".repeat(24)?"0x"+t.slice(-40).toLowerCase():null;
}
function seconds(v,label){
  if(v===undefined||v===null)return null;
  if(!Number.isSafeInteger(v)||v<0)throw new Error("Invalid "+label+"; use unix seconds.");
  return BigInt(v);
}

export function networkKey(value){
  const key=ALIASES[value]??value;
  if(typeof key!=="string"||!Object.hasOwn(NETWORKS,key))
    throw new Error("Unsupported network; use eip155:8453, eip155:84532, eip155:137, eip155:42161, eip155:10 or eip155:1.");
  return key;
}

/* X-PAYMENT-RESPONSE / PAYMENT-RESPONSE header: base64 of a JSON settle response. */
export function decodePaymentResponse(header){
  if(typeof header!=="string"||!header.trim()||header.length>8192)
    throw new Error("Invalid payment response header.");
  let body;
  try{
    const bin=atob(header.trim());
    body=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(bin,c=>c.charCodeAt(0))));
  }catch{throw new Error("Payment response is not base64 JSON.");}
  if(!body||typeof body!=="object"||Array.isArray(body))
    throw new Error("Payment response is not a JSON object.");
  return {
    success:body.success===true,
    transaction:typeof body.transaction==="string"?body.transaction:null,
    network:typeof body.network==="string"?body.network:null,
    payer:typeof body.payer==="string"?body.payer:null,
    errorReason:typeof body.errorReason==="string"?body.errorReason:null
  };
}

/* expected: what the seller asked for in its 402 payment requirements.
 * amount is in USDC atomic units (6 decimals) as a string, e.g. "1000" = $0.001. */
export function normalizeExpectation(expected){
  if(!expected||typeof expected!=="object")throw new Error("Missing expected payment.");
  const key=networkKey(expected.network);
  if(typeof expected.amount!=="string"||!UNITS.test(expected.amount))
    throw new Error("Invalid amount; use USDC atomic units as a string.");
  const notBefore=seconds(expected.notBefore,"notBefore"),notAfter=seconds(expected.notAfter,"notAfter");
  if(notBefore!==null&&notAfter!==null&&notAfter<notBefore)throw new Error("notAfter is before notBefore.");
  let authorizationNonce=null;
  if(expected.authorizationNonce!=null){
    if(typeof expected.authorizationNonce!=="string"||!HASH.test(expected.authorizationNonce))
      throw new Error("Invalid authorizationNonce; use a 0x-prefixed 32-byte hex string.");
    authorizationNonce=expected.authorizationNonce.toLowerCase();
  }
  return {
    network:key,
    payTo:address(expected.payTo,"payTo"),
    amount:BigInt(expected.amount),
    payer:expected.payer==null?null:address(expected.payer,"payer"),
    notBefore,notAfter,authorizationNonce
  };
}

/* Provider pool: at least two entries, every URL valid, no duplicate hostnames anywhere. */
export function normalizeProviderPool(providers){
  if(!Array.isArray(providers)||providers.length<2)
    throw new Error("At least two distinct RPC providers are required.");
  const seen=new Set();
  const pool=[];
  for(const value of providers){
    if(typeof value!=="string")throw new Error("Invalid RPC provider URL.");
    let url;
    try{url=new URL(value.trim());}catch{throw new Error("Invalid RPC provider URL.");}
    if(!["https:","http:"].includes(url.protocol)||!url.hostname)
      throw new Error("Invalid RPC provider URL.");
    if(url.username||url.password)
      throw new Error("RPC provider URL must not include credentials.");
    const host=url.hostname.toLowerCase().replace(/\.$/,"");
    if(seen.has(host))throw new Error("Duplicate RPC provider hostname: "+host);
    seen.add(host);
    pool.push(value.trim());
  }
  return pool;
}

class RpcFailure extends Error{
  constructor(kind,message,extra={}){
    super(message);
    this.name="RpcFailure";
    this.kind=kind;
    if(extra.status!==undefined)this.status=extra.status;
  }
}
function retryable(failure){
  if(failure.kind==="chain"||failure.kind==="cancelled")return false;
  if(failure.kind==="http")return failure.status===408||failure.status===429||failure.status>=500;
  return true;
}

async function rpc(url,method,params,fetcher,{timeoutMs,signal}){
  const controller=new AbortController();
  let timedOut=false;
  const timer=setTimeout(()=>{timedOut=true;controller.abort();},timeoutMs);
  const onAbort=()=>{clearTimeout(timer);controller.abort();};
  if(signal){if(signal.aborted){clearTimeout(timer);controller.abort();}else signal.addEventListener("abort",onAbort,{once:true});}
  try{
    const res=await fetcher(url,{
      method:"POST",cache:"no-store",redirect:"error",credentials:"omit",
      headers:{"content-type":"application/json","user-agent":USER_AGENT},
      body:JSON.stringify({jsonrpc:"2.0",id:1,method,params}),
      signal:controller.signal
    });
    if(!res.ok)throw new RpcFailure("http","RPC HTTP "+res.status,{status:res.status});
    const body=await res.json();
    if(body?.error||!Object.hasOwn(body??{},"result"))throw new RpcFailure("rpc","RPC error");
    return body.result;
  }catch(error){
    if(error instanceof RpcFailure)throw error;
    if(signal?.aborted)throw new RpcFailure("cancelled","Cancelled after the quorum was decided.");
    if(timedOut)throw new RpcFailure("timeout","RPC timed out after "+timeoutMs+" ms.");
    throw new RpcFailure("network","RPC network error.");
  }finally{
    clearTimeout(timer);
    if(signal)signal.removeEventListener("abort",onAbort);
  }
}

async function observe(url,net,hash,fetcher,options){
  if(quantity(await rpc(url,"eth_chainId",[],fetcher,options),"chain id")!==net.chainId)
    throw new RpcFailure("chain","Incorrect RPC chain");
  const [tx,receipt,finalized]=await Promise.all([
    rpc(url,"eth_getTransactionByHash",[hash],fetcher,options),
    rpc(url,"eth_getTransactionReceipt",[hash],fetcher,options),
    rpc(url,"eth_getBlockByNumber",["finalized",false],fetcher,options)
  ]);
  if(!tx||!receipt||!receipt.blockNumber)return null;
  const block=await rpc(url,"eth_getBlockByNumber",[receipt.blockNumber,false],fetcher,options);
  if(!block||!finalized)throw new RpcFailure("finality","RPC finality data absent");
  return {tx,receipt,block,finalized};
}

function analyze(snap,net,exp,payer,hash){
  if(!snap)return {verdict:"pending",reason:"Transaction not found or not yet mined."};
  const {tx,receipt,block,finalized}=snap;
  const finality=blockIdentity(finalized,"finalized block");
  blockIdentity(block,"receipt block");
  if(lower(tx?.hash)!==hash||lower(receipt?.transactionHash)!==hash||
     !HASH.test(receipt?.blockHash||"")||
     lower(tx?.blockHash)!==lower(receipt.blockHash)||
     lower(block?.hash)!==lower(receipt.blockHash)||
     quantity(tx?.blockNumber,"tx block")!==quantity(receipt.blockNumber,"receipt block")||
     quantity(block?.number,"block number")!==quantity(receipt.blockNumber,"block number"))
    throw new Error("RPC block or hash mismatch");
  const height=quantity(receipt.blockNumber,"block height"),
    finalizedHeight=finality.height,
    ts=quantity(block.timestamp,"block timestamp");
  if(ts>BigInt(Math.floor(Date.now()/1000)+120))throw new Error("Future block timestamp");
  if(finalizedHeight===height&&finality.hash!==lower(receipt.blockHash))
    return {verdict:"contradictory",reason:DISAGREE_REASON};
  if(receipt.status!=="0x0"&&receipt.status!=="0x1")throw new Error("Invalid RPC receipt status");
  if(finalizedHeight<height)
    return {verdict:"pending",reason:"Included in block #"+height+" but not finalized yet; timing depends on the network."};
  const rejected=(reason,transfers=[],authorizationUsedCount=null)=>({
    verdict:"rejected",reason,fingerprint:JSON.stringify({
      reason,blockTimestamp:ts.toString(),authorizationUsedCount,
      transfers:transfers.map(m=>JSON.stringify({...m,amount:m.amount.toString()})).sort()
    })
  });
  if(receipt.status==="0x0")return rejected("Transaction reverted.");
  if(!Array.isArray(receipt.logs))throw new Error("Missing event logs");
  const matches=[];
  for(const log of receipt.logs){
    if(lower(log?.address)!==net.usdc||log.removed===true||!Array.isArray(log.topics)||
       log.topics.length!==3||lower(log.topics[0])!==TRANSFER_TOPIC)continue;
    const from=topicAddress(log.topics[1]),to=topicAddress(log.topics[2]);
    if(to!==exp.payTo)continue;
    if(!from)throw new Error("Malformed USDC transfer");
    if(payer&&from!==payer)continue;
    if(!DATA32.test(log.data||""))throw new Error("Malformed USDC transfer");
    if(lower(log.transactionHash)!==hash||lower(log.blockHash)!==lower(receipt.blockHash)||
       (log.blockNumber!==undefined&&quantity(log.blockNumber,"log block")!==height))
      throw new Error("Transfer log does not match receipt");
    const logIndex=log.logIndex==null?null:"0x"+quantity(log.logIndex,"log index").toString(16);
    matches.push({from,to,amount:BigInt(log.data),logIndex});
  }
  if(matches.length===0)
    return rejected("No Circle USDC transfer to payTo"+(payer?" from this payer":"")+" in this transaction.");
  if(matches.length>1)
    return rejected("More than one matching USDC transfer; ambiguous.",matches);
  const m=matches[0];
  if(m.amount!==exp.amount)
    return rejected("Transferred "+m.amount+" units, "+(m.amount<exp.amount?"less":"more")+" than the expected "+exp.amount+".",matches);
  if((exp.notBefore!==null&&ts<exp.notBefore)||(exp.notAfter!==null&&ts>exp.notAfter))
    return rejected("Transfer is outside the expected time window.",matches);
  if(exp.authorizationNonce){
    const used=receipt.logs.filter(log=>
      lower(log?.address)===net.usdc&&log.removed!==true&&Array.isArray(log.topics)&&
      log.topics.length===3&&lower(log.topics[0])===AUTHORIZATION_USED_TOPIC&&
      topicAddress(log.topics[1])===m.from&&lower(log.topics[2])===exp.authorizationNonce&&
      lower(log.transactionHash)===hash&&lower(log.blockHash)===lower(receipt.blockHash)&&
      (log.blockNumber===undefined||quantity(log.blockNumber,"log block")===height));
    if(used.length!==1)
      return rejected("No unique Circle USDC AuthorizationUsed event for the supplied authorizationNonce and payer in this transaction.",matches,used.length);
  }
  const evidence={
    transaction:hash,blockNumber:height.toString(),blockHash:lower(receipt.blockHash),
    blockTimestamp:ts.toString(),token:net.usdc,from:m.from,to:m.to,
    amount:m.amount.toString(),logIndex:m.logIndex===null?null:String(m.logIndex)
  };
  return {verdict:"settled",evidence,fingerprint:JSON.stringify(evidence),finalizedHeight};
}

/* Quorum rule: the first two providers that complete successfully form the quorum.
 * Both must agree on verdict and evidence. A disagreement returns contradictory at once,
 * with each completed provider's verdict in observations, and no further providers are
 * consulted (no majority vote, no shopping for a pair). Fewer than two successes is
 * unavailable. Failed providers are retried at most once, within the overall time budget. */
async function runQuorum(pool,net,exp,payer,hash,fetcher,limits){
  const startedAt=Date.now();
  const deadline=startedAt+limits.budgetMs;
  const diagnostics=pool.map(url=>({host:new URL(url).hostname,attempts:0,outcome:"skipped",verdict:null,elapsedMs:null,error:null}));
  const attempts=pool.map(()=>0);
  const pending=new Map();
  const queue=pool.map((_,index)=>index);
  const successes=[];
  let totalAttempts=0;
  let decision=null;

  const decide=async()=>{
    if(successes.length<QUORUM)return null;
    const ordered=[...successes].sort((a,b)=>a.index-b.index);
    const first=ordered[0];
    const observations=()=>ordered.map(item=>({provider:pool[item.index],verdict:item.value.verdict}));
    if(ordered.some(a=>ordered.some(b=>a.value.finality&&b.value.finality&&
       a.value.finality.height===b.value.finality.height&&
       a.value.finality.hash!==b.value.finality.hash)))
      return {verdict:"contradictory",reason:DISAGREE_REASON,observations:observations()};
    if(ordered.some(item=>item.value.verdict!==first.value.verdict))
      return {verdict:"contradictory",reason:DISAGREE_REASON,observations:observations()};
    const mined=ordered.filter(item=>item.value.receiptBlock);
    if(mined.some(item=>item.value.receiptBlock.height!==mined[0].value.receiptBlock.height||
       item.value.receiptBlock.hash!==mined[0].value.receiptBlock.hash))
      return {verdict:"contradictory",reason:DISAGREE_REASON,observations:observations()};
    if(first.value.verdict==="contradictory")
      return {verdict:"contradictory",reason:first.value.reason,observations:observations()};
    if(["settled","rejected"].includes(first.value.verdict)){
      /* A lagging finalized head is normal. Compare the higher observer's
       * canonical block at the lower finalized height, never the two heights' hashes.
       * Keep these observers: missing evidence is unavailable, not a reason to shop. */
      /* Preserve the output pair's own common height before connecting any
       * additional completed observer; a lower third head cannot replace it. */
      for(const item of ordered.slice(1)){
        const [low,high]=first.value.finality.height<item.value.finality.height?[first,item]:[item,first];
        if(low.value.finality.height===high.value.finality.height)continue;
        const remaining=deadline-Date.now();
        if(remaining<=0)return {verdict:"unavailable",reason:UNAVAILABLE_REASON};
        const controller=new AbortController();
        let timer;
        try{
          const anchor=blockIdentity(await Promise.race([
            rpc(pool[high.index],"eth_getBlockByNumber",["0x"+low.value.finality.height.toString(16),false],fetcher,
              {timeoutMs:Math.min(limits.timeoutMs,remaining),signal:controller.signal}),
            new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(new RpcFailure("timeout","Common finality lookup timed out"));},Math.min(limits.timeoutMs,remaining));})
          ]),"common finalized block");
          if(anchor.height!==low.value.finality.height)throw new RpcFailure("finality","Common finalized height mismatch");
          if(anchor.hash!==low.value.finality.hash||
             (anchor.height===high.value.receiptBlock.height&&anchor.hash!==high.value.receiptBlock.hash))
            return {verdict:"contradictory",reason:DISAGREE_REASON,observations:observations()};
        }catch{
          return {verdict:"unavailable",reason:UNAVAILABLE_REASON};
        }finally{clearTimeout(timer);controller.abort();}
      }
    }
    if(first.value.verdict==="rejected"&&ordered.some(item=>item.value.fingerprint!==first.value.fingerprint))
      return {verdict:"contradictory",reason:DIFFERENT_DATA_REASON,observations:observations()};
    if(first.value.verdict!=="settled")
      return {verdict:first.value.verdict,reason:first.value.reason};
    if(ordered.some(item=>item.value.fingerprint!==first.value.fingerprint))
      return {verdict:"contradictory",reason:DIFFERENT_DATA_REASON,observations:observations()};
    const pair=ordered.slice(0,QUORUM);
    const [a,b]=pair;
    return {verdict:"settled",reason:SETTLED_REASON,evidence:{
      ...a.value.evidence,
      finalizedHeight:(a.value.finalizedHeight<b.value.finalizedHeight?a.value.finalizedHeight:b.value.finalizedHeight).toString(),
      providers:pair.map(p=>pool[p.index])
    }};
  };

  const launch=(index)=>{
    const controller=new AbortController();
    const t0=Date.now();
    attempts[index]+=1;
    totalAttempts+=1;
    const entry={index,controller,done:false,result:null,promise:null};
    entry.promise=(async()=>{
      try{
        const snapshot=await observe(pool[index],net,hash,fetcher,{timeoutMs:limits.timeoutMs,signal:controller.signal});
        const value=analyze(snapshot,net,exp,payer,hash);
        if(snapshot){
          value.finality=blockIdentity(snapshot.finalized,"finalized block");
          value.receiptBlock=blockIdentity(snapshot.block,"receipt block");
        }
        entry.result={ok:true,value,elapsedMs:Date.now()-t0};
      }catch(error){
        const failure=error instanceof RpcFailure?error:new RpcFailure("error",String(error?.message||"Verification failed."));
        entry.result={ok:false,elapsedMs:Date.now()-t0,error:{
          kind:failure.kind,message:failure.message,status:failure.status??null,retryable:retryable(failure)
        }};
      }
      entry.done=true;
    })();
    pending.set(index,entry);
  };

  while(!decision){
    const desired=Math.min(limits.concurrency,QUORUM-successes.length+1);
    while(pending.size<desired&&queue.length&&totalAttempts<limits.maxAttempts&&Date.now()<deadline)
      launch(queue.shift());
    if(pending.size===0)break;
    const remaining=deadline-Date.now();
    if(remaining<=0)break;
    let budgetTimer;
    try{
      await Promise.race([
        Promise.race([...pending.values()].map(entry=>entry.promise)),
        new Promise(resolve=>{budgetTimer=setTimeout(resolve,remaining);})
      ]);
    }finally{clearTimeout(budgetTimer);}
    if(Date.now()>=deadline&&![...pending.values()].some(entry=>entry.done))break;
    for(const [index,entry] of [...pending]){
      if(!entry.done)continue;
      pending.delete(index);
      const d=diagnostics[index];
      d.attempts=attempts[index];
      d.elapsedMs=entry.result.elapsedMs;
      if(entry.result.ok){
        d.outcome="ok";d.verdict=entry.result.value.verdict;
        successes.push({index,value:entry.result.value});
      }else{
        d.outcome="failed";d.error=entry.result.error;
        if(entry.result.error.retryable&&attempts[index]<limits.maxAttemptsPerProvider&&totalAttempts<limits.maxAttempts)
          queue.push(index);
      }
    }
    decision=await decide();
  }

  const cancelled=decision!==null;
  for(const [index,entry] of pending){
    entry.controller.abort();
    diagnostics[index].attempts=attempts[index];
    if(diagnostics[index].outcome==="skipped")diagnostics[index].outcome=cancelled?"cancelled":"timeout";
  }
  const result=decision??{verdict:"unavailable",reason:UNAVAILABLE_REASON};
  return {...result,diagnostics:{attempts:totalAttempts,providers:diagnostics,quorum:result.evidence?.providers??[]}};
}

function emitLog(sink,entry){
  const write=typeof sink==="function"?sink:(line)=>console.log(line);
  try{write(JSON.stringify(entry));}catch{}
}

/* verifySettlement({expected, paymentResponse?, transaction?}, {fetcher?, providers?, transport?, log?, ...limits})
 * verdict: settled | pending | rejected | contradictory | unavailable. A settled result also
 * carries boundBy: "authorization" when authorizationNonce was supplied and matched, or
 * "amount-only" when no nonce was supplied (the rule that produced the verdict). Never throws
 * for chain state; throws only for invalid input. One structured JSON log line is written per
 * check via options.log (default: console.log). The log never contains request bodies, the
 * paymentResponse header or caller-supplied fields other than the transaction hash. */
export async function verifySettlement(input,options={}){
  const startedAt=Date.now();
  const fetcher=options.fetcher??((...args)=>globalThis.fetch(...args));
  const exp=normalizeExpectation(input?.expected);
  const net=NETWORKS[exp.network];
  const claim=input?.paymentResponse==null?null:decodePaymentResponse(input.paymentResponse);
  const rawHash=input?.transaction??claim?.transaction;
  if(!rawHash)throw new Error("Missing transaction hash.");
  const hash=txHash(rawHash);
  const facilitatorClaimedSuccess=claim?claim.success:null;
  const transport=typeof options.transport==="string"&&options.transport?options.transport:"library";
  let diagnostics={attempts:0,providers:[],quorum:[]};

  const finish=(verdict,reason,extra={})=>{
    /* Which rule produced a settled verdict: the nonce binding when the caller supplied
     * authorizationNonce (and it matched), otherwise exact-amount matching alone. */
    const boundBy=verdict==="settled"?(exp.authorizationNonce?"authorization":"amount-only"):null;
    const result={
      network:exp.network,transaction:hash,facilitatorClaimedSuccess,readOnly:true,stored:false,
      verdict,reason,...extra,
      ...(boundBy?{boundBy}:{}),
      facilitatorClaimContradicted:facilitatorClaimedSuccess===true&&verdict==="rejected"
    };
    emitLog(options.log,{
      event:"x402_verify",
      at:new Date().toISOString(),
      transport,
      network:exp.network,
      transaction:hash,
      verdict:result.verdict,
      boundBy,
      facilitatorClaimedSuccess,
      facilitatorClaimContradicted:result.facilitatorClaimContradicted,
      elapsedMs:Date.now()-startedAt,
      attempts:diagnostics.attempts,
      quorum:diagnostics.quorum,
      providers:diagnostics.providers
    });
    return result;
  };

  /* Checks on the facilitator's claim that need no RPC call. */
  if(claim){
    if(claim.transaction&&input.transaction&&lower(claim.transaction)!==hash)
      return finish("rejected","Payment response names a different transaction.");
    if(claim.network){
      let claimed;
      try{claimed=networkKey(claim.network);}catch{claimed=null;}
      if(claimed!==exp.network)return finish("rejected","Payment response network does not match the expected network.");
    }
    if(claim.payer&&exp.payer&&lower(claim.payer)!==exp.payer)
      return finish("rejected","Payment response payer does not match the expected payer.");
  }
  let payer=exp.payer;
  if(!payer&&claim?.payer){
    if(!ADDR.test(claim.payer))return finish("rejected","Payment response payer is not a valid address.");
    payer=claim.payer.toLowerCase();
  }

  const pool=normalizeProviderPool(options.providers??net.providers);
  const limits={...DEFAULT_LIMITS};
  for(const key of Object.keys(DEFAULT_LIMITS))
    if(Number.isFinite(options[key])&&options[key]>0)limits[key]=options[key];

  const outcome=await runQuorum(pool,net,exp,payer,hash,fetcher,limits);
  diagnostics=outcome.diagnostics;
  return finish(outcome.verdict,outcome.reason,{
    ...(outcome.evidence?{evidence:outcome.evidence}:{}),
    ...(outcome.observations?{observations:outcome.observations}:{})
  });
}
