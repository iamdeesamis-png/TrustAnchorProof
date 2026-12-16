from __future__ import annotations
import hashlib,hmac,json,re
from datetime import datetime,timezone,timedelta
API_VERSION="1.0"
REGISTRY="TrustAnchorRegistry/1"
TIMESTAMP="TrustedTimestampToken/1"
REVOCATION="AnchorRevocationEvidence/1"
ROTATION="AnchorRotation/1"
CONSISTENCY="AnchorConsistencyRecord/1"
DECISION="TrustAnchorDecision/1"
ZERO="0"*64
HASH=re.compile(r"^[0-9a-f]{64}$")
ID=re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
class TrustError(ValueError): pass
class SchemaError(TrustError): pass
class IntegrityError(TrustError): pass
class AnchorError(TrustError): pass
class ChainError(TrustError): pass
class FreshnessError(TrustError): pass
class RevokedError(TrustError): pass
class PinError(TrustError): pass
class RotationError(TrustError): pass
class SplitViewError(TrustError): pass
class ContinuityError(TrustError): pass
class ReplayError(TrustError): pass

def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest(x): return hashlib.sha256(canonical(x).encode()).hexdigest()
def file_digest(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1024*1024),b""): h.update(b)
 return h.hexdigest()
def parse_time(s):
 if not isinstance(s,str): raise FreshnessError("timestamp must be timezone-aware ISO-8601")
 try:
  t=datetime.fromisoformat(s.replace("Z","+00:00"))
  if t.tzinfo is None: raise ValueError()
  return t.astimezone(timezone.utc)
 except Exception as e: raise FreshnessError("invalid timezone-aware timestamp") from e
def iso(t=None): return (t or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
def test_key(anchor_id,key_id): return hashlib.sha256(("TRUSTANCHORPROOF-SYNTHETIC-TEST-ONLY:"+anchor_id+":"+key_id).encode()).digest()
def test_fp(anchor_id,key_id): return hashlib.sha256(("TRUSTANCHORPROOF-FINGERPRINT-TEST-ONLY:"+anchor_id+":"+key_id).encode()).hexdigest()
def test_mac(anchor_id,key_id,payload): return hmac.new(test_key(anchor_id,key_id),digest(payload).encode(),hashlib.sha256).hexdigest()
def without(x,k): return {a:b for a,b in x.items() if a!=k}
def subject(a): return {k:v for k,v in a.items() if k not in ("fingerprint","signature")}
def anchor_fingerprint(a): return hashlib.sha256(canonical(subject(a)).encode()).hexdigest()
def sign_payload(payload,signer):
 return {"algorithm":"HMAC-SHA256-TEST-ONLY","signer_id":signer["anchor_id"],"signer_fingerprint":signer["fingerprint"],"key_id":signer["key_id"],"value":test_mac(signer["anchor_id"],signer["key_id"],payload)}
def verify_sig(payload,sig,signer):
 if sig.get("algorithm")!="HMAC-SHA256-TEST-ONLY" or sig.get("signer_id")!=signer["anchor_id"] or sig.get("signer_fingerprint")!=signer["fingerprint"] or sig.get("key_id")!=signer["key_id"]:
  raise IntegrityError("synthetic signature signer metadata mismatch")
 if not hmac.compare_digest(str(sig.get("value","")),test_mac(signer["anchor_id"],signer["key_id"],payload)):
  raise IntegrityError("synthetic signature verification failed")
 return True
def make_anchor(anchor_id,issuer,role,parent_id,purpose,scope,key_id="test-key-1",status="ACTIVE",valid_from="2026-01-01T00:00:00Z",expires_at="2028-01-01T00:00:00Z"):
 a={"anchor_id":anchor_id,"issuer":issuer,"role":role,"parent_id":parent_id,"purpose":purpose,"scope":sorted(set(scope)),"key_id":key_id,"status":status,"valid_from":valid_from,"expires_at":expires_at,"algorithm":"HMAC-SHA256-TEST-ONLY"}
 a["fingerprint"]=anchor_fingerprint(a)
 return a
def make_registry(anchors,pins=None,revocations=None,version=1):
 return {"schema":REGISTRY,"version":version,"assurance":"SYNTHETIC_TEST_ONLY_NO_PRODUCTION_TRUST","anchors":anchors,"pinned_fingerprints":sorted(pins if pins is not None else [a["fingerprint"] for a in anchors if a["role"]=="root"]),"revocations":revocations or []}
def sign_anchor(anchor,signer):
 a=dict(anchor); a["signature"]=sign_payload(subject(a)|{"fingerprint":a["fingerprint"]},signer); return a
def registry_digest(r): return digest(r)
def verify_registry(registry,now=None,required_pins=None):
 if not isinstance(registry,dict) or set(registry)!={"schema","version","assurance","anchors","pinned_fingerprints","revocations"} or registry.get("schema")!=REGISTRY:
  raise SchemaError("trust-anchor registry schema invalid")
 if registry["assurance"]!="SYNTHETIC_TEST_ONLY_NO_PRODUCTION_TRUST": raise AnchorError("unsupported trust assurance; production identity not claimed")
 if not isinstance(registry["anchors"],list) or not registry["anchors"]: raise AnchorError("no trust anchors configured")
 current=now or datetime.now(timezone.utc)
 byid={}; fps=set()
 for a in registry["anchors"]:
  if not isinstance(a,dict) or set(a)!={"anchor_id","issuer","role","parent_id","purpose","scope","key_id","status","valid_from","expires_at","algorithm","fingerprint","signature"}: raise SchemaError("anchor entry schema invalid")
  aid=a["anchor_id"]
  if not ID.fullmatch(str(aid)) or aid in byid: raise AnchorError("duplicate or invalid anchor id")
  if a["role"] not in ("root","intermediate","issuer"): raise AnchorError("invalid anchor role")
  if not isinstance(a["scope"],list) or not a["scope"] or len(set(a["scope"]))!=len(a["scope"]): raise SchemaError("anchor scope empty or duplicated")
  if a["status"]!="ACTIVE": raise RevokedError("anchor inactive/revoked: "+aid)
  if a["algorithm"]!="HMAC-SHA256-TEST-ONLY" or a["fingerprint"]!=anchor_fingerprint(a): raise IntegrityError("anchor fingerprint/algorithm mismatch")
  if a["fingerprint"] in fps: raise AnchorError("duplicate anchor fingerprint")
  fps.add(a["fingerprint"]); byid[aid]=a
  if current<parse_time(a["valid_from"]) or current>=parse_time(a["expires_at"]): raise FreshnessError("anchor outside validity window: "+aid)
 revoked={(x.get("anchor_id"),x.get("fingerprint")) for x in registry["revocations"] if isinstance(x,dict)}
 for aid,a in byid.items():
  if (aid,a["fingerprint"]) in revoked: raise RevokedError("anchor revocation evidence applies: "+aid)
  parent_id=a["parent_id"]
  if a["role"]=="root":
   if parent_id is not None: raise ChainError("root must not have parent")
   signer=a
  else:
   if parent_id not in byid: raise ChainError("missing parent anchor: "+str(parent_id))
   signer=byid[parent_id]
   expected="root" if a["role"]=="intermediate" else "intermediate"
   if signer["role"]!=expected: raise ChainError("anchor hierarchy role mismatch")
  verify_sig(subject(a)|{"fingerprint":a["fingerprint"]},a["signature"],signer)
 # detect cycles and ensure every path terminates at a pinned root
 pins=set(registry["pinned_fingerprints"])
 if len(pins)!=len(registry["pinned_fingerprints"]) or any(not HASH.fullmatch(str(x)) for x in pins): raise PinError("pinned fingerprint list invalid")
 if required_pins is not None and pins!=set(required_pins): raise PinError("pinned trust anchor set changed")
 for aid,a in byid.items():
  seen=set(); cur=a
  while cur["role"]!="root":
   if cur["anchor_id"] in seen: raise ChainError("anchor hierarchy cycle")
   seen.add(cur["anchor_id"]); cur=byid[cur["parent_id"]]
  if cur["fingerprint"] not in pins: raise PinError("chain terminates at unpinned root")
 return {"valid":True,"anchors":len(byid),"pinned_roots":len(pins),"registry_sha256":registry_digest(registry),"assurance":registry["assurance"]}
def find_anchor(registry,anchor_id,role=None):
 for a in registry["anchors"]:
  if a["anchor_id"]==anchor_id and (role is None or a["role"]==role): return a
 raise AnchorError("required anchor not found: "+str(anchor_id))
def verify_anchor_purpose(anchor,purpose,scope):
 if anchor["purpose"]!=purpose: raise AnchorError("anchor purpose mismatch")
 if not set(scope).issubset(set(anchor["scope"])): raise AnchorError("anchor scope does not cover requested scope")
 return True
def make_timestamp_token(tsa,evidence_sha256,observed_at,issued_at,expires_at,nonce="synthetic-tsa-nonce"):
 x={"schema":TIMESTAMP,"token_id":"tsa-"+digest({"evidence":evidence_sha256,"nonce":nonce})[:16],"tsa_anchor_id":tsa["anchor_id"],"tsa_fingerprint":tsa["fingerprint"],"evidence_sha256":evidence_sha256,"observed_at":observed_at,"issued_at":issued_at,"expires_at":expires_at,"nonce_sha256":hashlib.sha256(nonce.encode()).hexdigest(),"assurance":"SYNTHETIC_TEST_ONLY"}
 x["signature"]=sign_payload(x,tsa); return x
def verify_timestamp_token(token,registry,evidence_sha256,now=None,used_nonces=None,max_skew_seconds=60,max_age_seconds=300):
 if not isinstance(token,dict) or token.get("schema")!=TIMESTAMP: raise SchemaError("timestamp token schema invalid")
 tsa=find_anchor(registry,token.get("tsa_anchor_id"),"issuer")
 verify_anchor_purpose(tsa,"timestamp",["evidence:timestamp"])
 if token.get("tsa_fingerprint")!=tsa["fingerprint"]: raise IntegrityError("TSA fingerprint mismatch")
 verify_sig(without(token,"signature"),token["signature"],tsa)
 if token.get("evidence_sha256")!=evidence_sha256: raise IntegrityError("timestamp token not bound to exact evidence digest")
 nonce=token.get("nonce_sha256")
 if not HASH.fullmatch(str(nonce)) or nonce in set(used_nonces or []): raise ReplayError("timestamp nonce invalid or replayed")
 current=now or datetime.now(timezone.utc); observed=parse_time(token["observed_at"]); start=parse_time(token["issued_at"]); end=parse_time(token["expires_at"])
 if end<=start or current<start or current>=end: raise FreshnessError("timestamp token outside validity window")
 if abs((current-observed).total_seconds())>max_skew_seconds: raise FreshnessError("timestamp clock skew exceeds limit")
 if (current-start).total_seconds()>max_age_seconds: raise FreshnessError("timestamp token stale")
 if token.get("assurance")!="SYNTHETIC_TEST_ONLY": raise AnchorError("timestamp assurance not test-labeled")
 return {"valid":True,"tsa":tsa["anchor_id"],"evidence_sha256":evidence_sha256,"assurance":"SYNTHETIC_TEST_ONLY"}
def make_revocation_evidence(authority,anchor,kind,status,issued_at,expires_at,serial,nonce="synthetic-revocation-nonce"):
 if kind not in ("CRL","OCSP"): raise SchemaError("revocation kind must be CRL or OCSP")
 x={"schema":REVOCATION,"evidence_id":"rev-"+digest({"serial":serial,"nonce":nonce})[:16],"kind":kind,"authority_anchor_id":authority["anchor_id"],"target_anchor_id":anchor["anchor_id"],"target_fingerprint":anchor["fingerprint"],"serial":serial,"status":status,"issued_at":issued_at,"expires_at":expires_at,"nonce_sha256":hashlib.sha256(nonce.encode()).hexdigest(),"assurance":"SYNTHETIC_TEST_ONLY"}
 x["signature"]=sign_payload(x,authority); return x
def verify_revocation_evidence(ev,registry,target,now=None,used_evidence=None):
 if not isinstance(ev,dict) or ev.get("schema")!=REVOCATION or ev.get("kind") not in ("CRL","OCSP"): raise SchemaError("CRL/OCSP evidence schema invalid")
 authority=find_anchor(registry,ev.get("authority_anchor_id"),"issuer")
 verify_anchor_purpose(authority,"revocation",["anchor:revocation"])
 verify_sig(without(ev,"signature"),ev["signature"],authority)
 if ev.get("target_anchor_id")!=target["anchor_id"] or ev.get("target_fingerprint")!=target["fingerprint"]: raise IntegrityError("revocation target substitution")
 nonce=ev.get("nonce_sha256")
 if nonce in set(used_evidence or []): raise ReplayError("revocation evidence replayed")
 current=now or datetime.now(timezone.utc)
 if current<parse_time(ev["issued_at"]) or current>=parse_time(ev["expires_at"]): raise FreshnessError("revocation evidence expired or not yet valid")
 if ev["status"] in ("REVOKED","SUSPENDED","EXPIRED"): raise RevokedError("anchor status "+ev["status"])
 if ev["status"]!="GOOD": raise RevokedError("unknown revocation status fails closed")
 return {"valid":True,"kind":ev["kind"],"status":"GOOD","target":target["anchor_id"]}
def verify_anchor_rotation(old,new,record,registry,now=None):
 if not isinstance(record,dict) or record.get("schema")!=ROTATION: raise SchemaError("rotation record schema invalid")
 if record.get("old_anchor_id")!=old["anchor_id"] or record.get("old_fingerprint")!=old["fingerprint"] or record.get("new_anchor_id")!=new["anchor_id"] or record.get("new_fingerprint")!=new["fingerprint"]: raise RotationError("rotation lineage mismatch")
 if new.get("parent_id")!=old.get("parent_id") or new.get("role")!=old.get("role") or new.get("purpose")!=old.get("purpose") or new.get("scope")!=old.get("scope") or new.get("issuer")!=old.get("issuer"): raise RotationError("rotation changed anchor identity, authority or scope")
 verify_sig(without(record,"signature"),record["signature"],old)
 current=now or datetime.now(timezone.utc)
 if current<parse_time(record["effective_at"]) or current>=parse_time(record["expires_at"]): raise FreshnessError("rotation evidence outside validity")
 if record.get("assurance")!="SYNTHETIC_TEST_ONLY": raise RotationError("rotation assurance not test-labeled")
 if old["fingerprint"] not in registry["pinned_fingerprints"]: raise PinError("old pinned fingerprint missing from rotation lineage")
 return {"valid":True,"old":old["fingerprint"],"new":new["fingerprint"],"assurance":"SYNTHETIC_TEST_ONLY"}
def make_rotation(old,new,effective_at,expires_at):
 x={"schema":ROTATION,"old_anchor_id":old["anchor_id"],"old_fingerprint":old["fingerprint"],"new_anchor_id":new["anchor_id"],"new_fingerprint":new["fingerprint"],"effective_at":effective_at,"expires_at":expires_at,"assurance":"SYNTHETIC_TEST_ONLY"}
 x["signature"]=sign_payload(x,old); return x
def verify_consistency(records):
 if not isinstance(records,list): raise SchemaError("consistency records must be a list")
 seen={}; prev=ZERO; expected=1
 for r in records:
  if not isinstance(r,dict) or r.get("schema")!=CONSISTENCY: raise SchemaError("consistency record schema invalid")
  tree=r.get("tree_id"); seq=r.get("sequence"); head=r.get("head_sha256")
  if not ID.fullmatch(str(tree)) or not isinstance(seq,int) or not HASH.fullmatch(str(head)): raise SchemaError("consistency fields invalid")
  key=(tree,seq)
  if key in seen and seen[key]!=head: raise SplitViewError("same tree/sequence has conflicting checkpoint roots")
  seen[key]=head
  if tree!="default": continue
  if seq!=expected or r.get("previous_head_sha256")!=prev: raise SplitViewError("consistency checkpoint fork, gap or parent mismatch")
  prev=head; expected+=1
 return {"valid":True,"checkpoints":len(records),"trees":len({r["tree_id"] for r in records})}
def verify_continuity(record,upstream):
 required=("boundaryproof","authorityproof","policyproof","executionproof")
 for k in required:
  if not HASH.fullmatch(str(upstream.get(k,""))): raise ContinuityError("missing/invalid upstream digest: "+k)
 if record.get("upstream_digests")!={k:upstream[k] for k in required}: raise ContinuityError("trust-anchor evidence not bound to exact upstream digests")
 return {"valid":True,"bound_repositories":list(required),"upstream_digests":record["upstream_digests"]}
def evaluate(registry,timestamp_tokens,revocations,consistency,continuity,upstream,now=None):
 checks={"registry":False,"production_trust":False,"timestamps":False,"revocations":False,"consistency":False,"continuity":False}
 reasons=[]
 try:
  v=verify_registry(registry,now); checks["registry"]=v["valid"]
  reasons.append("registry is synthetic-test-only; no production trust anchors configured")
 except TrustError as e: reasons.append(type(e).__name__+": "+str(e))
 if registry.get("assurance")=="PRODUCTION_AUTHENTICATED": checks["production_trust"]=True
 else: reasons.append("no production-authenticated trust anchor registry")
 try:
  for token in timestamp_tokens: verify_timestamp_token(token,registry,token.get("evidence_sha256"),now)
  checks["timestamps"]=bool(timestamp_tokens)
  if not timestamp_tokens: reasons.append("no live trusted timestamp tokens")
 except TrustError as e: reasons.append(type(e).__name__+": "+str(e))
 try:
  for ev in revocations: 
   target=find_anchor(registry,ev.get("target_anchor_id")); verify_revocation_evidence(ev,registry,target,now)
  checks["revocations"]=bool(revocations)
  if not revocations: reasons.append("no live CRL/OCSP evidence")
 except TrustError as e: reasons.append(type(e).__name__+": "+str(e))
 try: checks["consistency"]=verify_consistency(consistency)["valid"]
 except TrustError as e: reasons.append(type(e).__name__+": "+str(e))
 try: checks["continuity"]=verify_continuity(continuity,upstream)["valid"]
 except TrustError as e: reasons.append(type(e).__name__+": "+str(e))
 decision="ALLOW" if all(checks.values()) and checks["production_trust"] else "BLOCK"
 out={"schema":DECISION,"api_version":API_VERSION,"created_at":iso(now),"decision":decision,"checks":checks,"reasons":reasons,"execution_capability_created":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"mode":"OFFLINE_TRUST_ANCHOR_VERIFIER"}
 out["decision_sha256"]=digest(out); return out
def verify_decision(d):
 return isinstance(d,dict) and d.get("schema")==DECISION and d.get("decision") in ("ALLOW","BLOCK") and all(d.get(k) is False for k in ("execution_capability_created","execution_permitted","release_authorized","release_executed")) and hmac.compare_digest(str(d.get("decision_sha256","")),digest(without(d,"decision_sha256")))
