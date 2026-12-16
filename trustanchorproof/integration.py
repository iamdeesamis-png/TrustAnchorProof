import json
from pathlib import Path
from .core import file_digest,digest,verify_decision,DECISION,evaluate
REPOS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof")
def verify_manifest(root):
 root=Path(root).resolve(); mf=root/"MANIFEST.sha256"
 if not mf.is_file(): return {"valid":False,"checked":0,"errors":["manifest missing"],"manifest_sha256":None}
 errors=[]; checked=0; listed=set()
 for line in mf.read_text().splitlines():
  if not line.strip(): continue
  row=line.split("  ",1)
  if len(row)!=2: errors.append("malformed row"); continue
  expected,rel=row; p=(root/rel).resolve()
  if root not in p.parents: errors.append("manifest path escapes repository"); continue
  listed.add(str(p))
  if not p.is_file(): errors.append("missing "+rel); continue
  checked+=1
  if file_digest(p)!=expected: errors.append("digest mismatch "+rel)
 return {"valid":not errors and checked>0,"checked":checked,"errors":errors,"manifest_sha256":file_digest(mf)}
def read_json(p):
 x=json.loads(Path(p).read_text())
 if not isinstance(x,dict): raise ValueError("expected object "+str(p))
 return x
def collect_live(work=None):
 work=Path(work or Path.home()/"work")
 manifests={n:verify_manifest(work/n) for n in REPOS}
 digests={}
 for repo,rel in {
  "boundaryproof":"BoundaryProof/examples/live-boundary-decision.json",
  "authorityproof":"AuthorityProof/examples/live-authority-decision.json",
  "policyproof":"PolicyProof/examples/live-policy-decision.json",
  "executionproof":"ExecutionProof/examples/live-execution-decision.json"}.items():
  p=work/rel
  if p.is_file(): digests[repo]=file_digest(p)
  else: digests[repo]=None
 decisions={}
 for repo,rel in {
  "boundaryproof":"BoundaryProof/examples/live-boundary-decision.json",
  "authorityproof":"AuthorityProof/examples/live-authority-decision.json",
  "policyproof":"PolicyProof/examples/live-policy-decision.json",
  "executionproof":"ExecutionProof/examples/live-execution-decision.json"}.items():
  try:
   x=read_json(work/rel); decisions[repo]=x.get("decision","UNKNOWN")
  except Exception: decisions[repo]="MISSING_OR_INVALID"
 live_registry=work/"TrustAnchorProof/examples/live-trust-anchor-registry.json"
 return {"repositories":len(manifests),"manifests":manifests,"manifest_summary":{"repositories":len(manifests),"all_valid":all(x["valid"] for x in manifests.values()),"checked_files":sum(x["checked"] for x in manifests.values()),"failed":[k for k,v in manifests.items() if not v["valid"]]},
  "upstream_digests":digests,"upstream_decisions":decisions,
  "production_registry_configured":live_registry.is_file(),
  "live_registry_path":str(live_registry)}
def evaluate_live(work=None,now=None):
 s=collect_live(work)
 # No production trust registry or externally authenticated TSA/revocation data is accepted from synthetic fixtures.
 registry={"schema":"TrustAnchorRegistry/1","version":1,"assurance":"SYNTHETIC_TEST_ONLY_NO_PRODUCTION_TRUST","anchors":[],"pinned_fingerprints":[],"revocations":[]}
 continuity={"upstream_digests":s["upstream_digests"]}
 d=evaluate(registry,[],[],[],continuity,s["upstream_digests"],now)
 d["manifest_summary"]=s["manifest_summary"]; d["upstream_decisions"]=s["upstream_decisions"]
 d["production_registry_configured"]=s["production_registry_configured"]
 d["decision_sha256"]=digest({k:v for k,v in d.items() if k!="decision_sha256"})
 return d,s
