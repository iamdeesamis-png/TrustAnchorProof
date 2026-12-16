import argparse,json,sys
from pathlib import Path
from .integration import collect_live,evaluate_live
from .core import *
from .audit import Audit
ROOT=Path(__file__).resolve().parents[1]
def main():
 p=argparse.ArgumentParser(prog="trustanchorproof",description="Offline trust-anchor verifier; never executes.")
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("verify-sources")
 x=s.add_parser("evaluate-live"); x.add_argument("--out",default=str(ROOT/"examples/live-trust-anchor-decision.json")); x.add_argument("--audit",default=str(ROOT/"examples/trust-anchor-audit.jsonl"))
 x=s.add_parser("verify-audit"); x.add_argument("path",nargs="?",default=str(ROOT/"examples/trust-anchor-audit.jsonl"))
 a=p.parse_args()
 try:
  if a.cmd=="verify-audit": print(json.dumps(Audit(a.path).verify(),indent=2)); return 0
  if a.cmd=="verify-sources":
   x=collect_live(); print(json.dumps(x["manifest_summary"],indent=2)); return 0 if x["manifest_summary"]["all_valid"] else 2
  d,sources=evaluate_live()
  Path(a.out).parent.mkdir(parents=True,exist_ok=True); Path(a.out).write_text(json.dumps(d,indent=2,sort_keys=True)+"\n")
  audit=Audit(a.audit).append({"event":"live-trust-anchor-decision","decision":d["decision"],"decision_sha256":d["decision_sha256"],"checks":d["checks"],"manifest_summary":d["manifest_summary"],"upstream_decisions":d["upstream_decisions"],"execution_capability_created":False,"execution_permitted":False})
  print(json.dumps({"decision":d["decision"],"checks":d["checks"],"reasons":d["reasons"],"manifest_summary":d["manifest_summary"],"upstream_decisions":d["upstream_decisions"],"decision_sha256":d["decision_sha256"],"audit":audit,"execution_capability_created":False,"execution_permitted":False},indent=2))
  return 0 if d["decision"]=="ALLOW" else 2
 except Exception as e:
  print(json.dumps({"decision":"BLOCK","error":type(e).__name__,"message":str(e)})); return 2
if __name__=="__main__": raise SystemExit(main())
