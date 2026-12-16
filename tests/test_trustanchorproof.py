import copy,hashlib,json,random,subprocess,sys,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone
from trustanchorproof.core import *
from trustanchorproof.integration import collect_live,evaluate_live,verify_manifest
from trustanchorproof.audit import Audit
NOW=datetime(2026,12,16,12,0,tzinfo=timezone.utc)
def fixture():
 root=make_anchor("root-1","Synthetic Root CA","root",None,"root",["anchor:issue","anchor:timestamp","anchor:revocation","evidence:timestamp"])
 root["signature"]=sign_payload(subject(root)|{"fingerprint":root["fingerprint"]},root)
 inter=make_anchor("inter-1","Synthetic Intermediate CA","intermediate","root-1","intermediate",["anchor:issue","anchor:timestamp","anchor:revocation","evidence:timestamp"])
 inter["signature"]=sign_payload(subject(inter)|{"fingerprint":inter["fingerprint"]},root)
 tsa=make_anchor("tsa-1","Synthetic TSA","issuer","inter-1","timestamp",["evidence:timestamp"])
 tsa["signature"]=sign_payload(subject(tsa)|{"fingerprint":tsa["fingerprint"]},inter)
 rev=make_anchor("rev-1","Synthetic Revocation Authority","issuer","inter-1","revocation",["anchor:revocation"])
 rev["signature"]=sign_payload(subject(rev)|{"fingerprint":rev["fingerprint"]},inter)
 reg=make_registry([root,inter,tsa,rev],[root["fingerprint"],tsa["fingerprint"]])
 return reg,root,inter,tsa,rev
def signed_rotation(old,new):
 x={"schema":ROTATION,"old_anchor_id":old["anchor_id"],"old_fingerprint":old["fingerprint"],"new_anchor_id":new["anchor_id"],"new_fingerprint":new["fingerprint"],"effective_at":"2026-12-16T11:00:00Z","expires_at":"2026-12-16T13:00:00Z","assurance":"SYNTHETIC_TEST_ONLY"}
 x["signature"]=sign_payload(x,old); return x
class TrustAnchorProofTests(unittest.TestCase):
 def test_all_18_upstream_manifests_pass(self):
  x=collect_live()
  self.assertEqual(x["repositories"],18)
  self.assertTrue(x["manifest_summary"]["all_valid"],x["manifest_summary"]["failed"])
  self.assertEqual(x["manifest_summary"]["failed"],[])
 def test_live_registry_not_configured(self):
  x=collect_live()
  self.assertFalse(x["production_registry_configured"])
 def test_live_verdict_blocks_without_production_anchors(self):
  d,_=evaluate_live(now=NOW)
  self.assertEqual(d["decision"],"BLOCK")
  self.assertFalse(d["checks"]["production_trust"])
  for k in ("execution_capability_created","execution_permitted","release_authorized","release_executed"): self.assertFalse(d[k])
 def test_registry_valid_three_level_hierarchy(self):
  r,*_=fixture(); self.assertTrue(verify_registry(r,NOW)["valid"])
 def test_root_signature_forgery_rejected(self):
  r,*_=fixture(); r["anchors"][0]["signature"]["value"]="0"*64
  with self.assertRaises(IntegrityError): verify_registry(r,NOW)
 def test_intermediate_signature_forgery_rejected(self):
  r,*_=fixture(); r["anchors"][1]["signature"]["value"]="0"*64
  with self.assertRaises(IntegrityError): verify_registry(r,NOW)
 def test_issuer_signature_forgery_rejected(self):
  r,*_=fixture(); r["anchors"][2]["signature"]["value"]="0"*64
  with self.assertRaises(IntegrityError): verify_registry(r,NOW)
 def test_anchor_fingerprint_substitution_rejected(self):
  r,*_=fixture(); r["anchors"][2]["fingerprint"]="f"*64
  with self.assertRaises(IntegrityError): verify_registry(r,NOW)
 def test_expired_anchor_rejected(self):
  r,*_=fixture(); r["anchors"][0]["expires_at"]="2026-12-15T00:00:00Z"
  r["anchors"][0]["fingerprint"]=anchor_fingerprint(r["anchors"][0])
  r["anchors"][0]["signature"]=sign_payload(subject(r["anchors"][0])|{"fingerprint":r["anchors"][0]["fingerprint"]},r["anchors"][0])
  with self.assertRaises(FreshnessError): verify_registry(r,NOW)
 def test_not_yet_valid_anchor_rejected(self):
  r,*_=fixture(); r["anchors"][0]["valid_from"]="2027-01-01T00:00:00Z"
  r["anchors"][0]["fingerprint"]=anchor_fingerprint(r["anchors"][0])
  r["anchors"][0]["signature"]=sign_payload(subject(r["anchors"][0])|{"fingerprint":r["anchors"][0]["fingerprint"]},r["anchors"][0])
  with self.assertRaises(FreshnessError): verify_registry(r,NOW)
 def test_revoked_anchor_rejected(self):
  r,*_=fixture(); a=r["anchors"][2]; r["revocations"]=[{"anchor_id":a["anchor_id"],"fingerprint":a["fingerprint"]}]
  with self.assertRaises(RevokedError): verify_registry(r,NOW)
 def test_suspended_anchor_rejected(self):
  r,*_=fixture(); r["anchors"][2]["status"]="SUSPENDED"
  with self.assertRaises(RevokedError): verify_registry(r,NOW)
 def test_chain_break_missing_parent_rejected(self):
  r,*_=fixture(); a=r["anchors"][1]; a["parent_id"]="absent"; a["fingerprint"]=anchor_fingerprint(a); a["signature"]=sign_payload(subject(a)|{"fingerprint":a["fingerprint"]},r["anchors"][0])
  with self.assertRaises(ChainError): verify_registry(r,NOW)
 def test_chain_role_inversion_rejected(self):
  r,*_=fixture(); a=r["anchors"][1]; a["role"]="issuer"; a["fingerprint"]=anchor_fingerprint(a); a["signature"]=sign_payload(subject(a)|{"fingerprint":a["fingerprint"]},r["anchors"][0])
  with self.assertRaises(ChainError): verify_registry(r,NOW)
 def test_unpinned_root_rejected(self):
  r,*_=fixture(); r["pinned_fingerprints"]=["e"*64]
  with self.assertRaises(PinError): verify_registry(r,NOW)
 def test_pin_change_against_expected_rejected(self):
  r,*_=fixture()
  with self.assertRaises(PinError): verify_registry(r,NOW,required_pins={"a"*64})
 def test_duplicate_anchor_id_rejected(self):
  r,*_=fixture(); r["anchors"].append(copy.deepcopy(r["anchors"][2]))
  with self.assertRaises(AnchorError): verify_registry(r,NOW)
 def test_production_assurance_not_faked(self):
  r,*_=fixture(); r["assurance"]="PRODUCTION_AUTHENTICATED"
  with self.assertRaises(AnchorError): verify_registry(r,NOW)
 def test_timestamp_token_valid(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T12:00:00Z","2026-12-16T11:59:00Z","2026-12-16T12:04:00Z")
  self.assertTrue(verify_timestamp_token(tok,r,"a"*64,NOW)["valid"])
 def test_timestamp_evidence_digest_substitution_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T12:00:00Z","2026-12-16T11:59:00Z","2026-12-16T12:04:00Z")
  with self.assertRaises(IntegrityError): verify_timestamp_token(tok,r,"b"*64,NOW)
 def test_timestamp_tsa_fingerprint_substitution_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T12:00:00Z","2026-12-16T11:59:00Z","2026-12-16T12:04:00Z")
  tok["tsa_fingerprint"]="f"*64
  with self.assertRaises(IntegrityError): verify_timestamp_token(tok,r,"a"*64,NOW)
 def test_stale_timestamp_token_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T11:00:00Z","2026-12-16T10:59:00Z","2026-12-16T13:00:00Z")
  with self.assertRaises(FreshnessError): verify_timestamp_token(tok,r,"a"*64,NOW)
 def test_timestamp_clock_skew_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T11:55:00Z","2026-12-16T11:54:00Z","2026-12-16T12:04:00Z")
  with self.assertRaises(FreshnessError): verify_timestamp_token(tok,r,"a"*64,NOW)
 def test_expired_timestamp_token_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T12:00:00Z","2026-12-16T11:59:00Z","2026-12-16T11:59:30Z")
  with self.assertRaises(FreshnessError): verify_timestamp_token(tok,r,"a"*64,NOW)
 def test_replayed_timestamp_token_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T12:00:00Z","2026-12-16T11:59:00Z","2026-12-16T12:04:00Z")
  with self.assertRaises(ReplayError): verify_timestamp_token(tok,r,"a"*64,NOW,[tok["nonce_sha256"]])
 def test_timestamp_signature_tamper_rejected(self):
  r,_,_,tsa,_=fixture(); tok=make_timestamp_token(tsa,"a"*64,"2026-12-16T12:00:00Z","2026-12-16T11:59:00Z","2026-12-16T12:04:00Z")
  tok["observed_at"]="2026-12-16T12:00:30Z"
  with self.assertRaises(IntegrityError): verify_timestamp_token(tok,r,"a"*64,NOW)
 def test_crl_good_evidence_passes(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"CRL","GOOD","2026-12-16T11:00:00Z","2026-12-16T13:00:00Z","serial-1")
  self.assertTrue(verify_revocation_evidence(ev,r,r["anchors"][2],NOW)["valid"])
 def test_ocsp_good_evidence_passes(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"OCSP","GOOD","2026-12-16T11:00:00Z","2026-12-16T13:00:00Z","serial-2")
  self.assertEqual(verify_revocation_evidence(ev,r,r["anchors"][2],NOW)["status"],"GOOD")
 def test_revoked_crl_fails_closed(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"CRL","REVOKED","2026-12-16T11:00:00Z","2026-12-16T13:00:00Z","serial-3")
  with self.assertRaises(RevokedError): verify_revocation_evidence(ev,r,r["anchors"][2],NOW)
 def test_suspended_ocsp_fails_closed(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"OCSP","SUSPENDED","2026-12-16T11:00:00Z","2026-12-16T13:00:00Z","serial-4")
  with self.assertRaises(RevokedError): verify_revocation_evidence(ev,r,r["anchors"][2],NOW)
 def test_expired_revocation_evidence_rejected(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"OCSP","GOOD","2026-12-16T10:00:00Z","2026-12-16T11:00:00Z","serial-5")
  with self.assertRaises(FreshnessError): verify_revocation_evidence(ev,r,r["anchors"][2],NOW)
 def test_revocation_target_substitution_rejected(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"CRL","GOOD","2026-12-16T11:00:00Z","2026-12-16T13:00:00Z","serial-6")
  with self.assertRaises(IntegrityError): verify_revocation_evidence(ev,r,r["anchors"][3],NOW)
 def test_replayed_revocation_evidence_rejected(self):
  r,_,_,_,rev=fixture(); ev=make_revocation_evidence(rev,r["anchors"][2],"CRL","GOOD","2026-12-16T11:00:00Z","2026-12-16T13:00:00Z","serial-7")
  with self.assertRaises(ReplayError): verify_revocation_evidence(ev,r,r["anchors"][2],NOW,[ev["nonce_sha256"]])
 def test_rotation_valid_lineage(self):
  r,root,inter,tsa,rev=fixture()
  new=make_anchor("tsa-2","Synthetic TSA","issuer","inter-1","timestamp",["evidence:timestamp"],key_id="test-key-2")
  new["signature"]=sign_payload(subject(new)|{"fingerprint":new["fingerprint"]},inter)
  rec=make_rotation(tsa,new,"2026-12-16T11:00:00Z","2026-12-16T13:00:00Z")
  self.assertTrue(verify_anchor_rotation(tsa,new,rec,r,NOW)["valid"])
 def test_rotation_substitution_rejected(self):
  r,root,inter,tsa,rev=fixture()
  new=make_anchor("evil","Unexpected","issuer","inter-1","timestamp",["evidence:timestamp"])
  new["signature"]=sign_payload(subject(new)|{"fingerprint":new["fingerprint"]},inter)
  rec=make_rotation(tsa,new,"2026-12-16T11:00:00Z","2026-12-16T13:00:00Z")
  with self.assertRaises(RotationError): verify_anchor_rotation(tsa,new,rec,r,NOW)
 def test_rotation_tamper_rejected(self):
  r,root,inter,tsa,rev=fixture()
  new=make_anchor("tsa-2","Synthetic TSA","issuer","inter-1","timestamp",["evidence:timestamp"],key_id="test-key-2")
  new["signature"]=sign_payload(subject(new)|{"fingerprint":new["fingerprint"]},inter)
  rec=make_rotation(tsa,new,"2026-12-16T11:00:00Z","2026-12-16T13:00:00Z"); rec["new_fingerprint"]="f"*64
  with self.assertRaises(RotationError): verify_anchor_rotation(tsa,new,rec,r,NOW)
 def test_rotation_requires_old_anchor_pin(self):
  r,root,inter,tsa,rev=fixture(); r["pinned_fingerprints"]=[]
  new=make_anchor("tsa-2","Synthetic TSA","issuer","inter-1","timestamp",["evidence:timestamp"],key_id="test-key-2")
  new["signature"]=sign_payload(subject(new)|{"fingerprint":new["fingerprint"]},inter)
  rec=make_rotation(tsa,new,"2026-12-16T11:00:00Z","2026-12-16T13:00:00Z")
  with self.assertRaises(PinError): verify_anchor_rotation(tsa,new,rec,r,NOW)
 def test_consistency_valid_chain(self):
  records=[{"schema":CONSISTENCY,"tree_id":"default","sequence":1,"head_sha256":"a"*64,"previous_head_sha256":ZERO},{"schema":CONSISTENCY,"tree_id":"default","sequence":2,"head_sha256":"b"*64,"previous_head_sha256":"a"*64}]
  self.assertTrue(verify_consistency(records)["valid"])
 def test_split_view_same_sequence_rejected(self):
  records=[{"schema":CONSISTENCY,"tree_id":"default","sequence":1,"head_sha256":"a"*64,"previous_head_sha256":ZERO},{"schema":CONSISTENCY,"tree_id":"default","sequence":1,"head_sha256":"b"*64,"previous_head_sha256":ZERO}]
  with self.assertRaises(SplitViewError): verify_consistency(records)
 def test_consistency_gap_rejected(self):
  with self.assertRaises(SplitViewError): verify_consistency([{"schema":CONSISTENCY,"tree_id":"default","sequence":2,"head_sha256":"a"*64,"previous_head_sha256":ZERO}])
 def test_consistency_parent_fork_rejected(self):
  records=[{"schema":CONSISTENCY,"tree_id":"default","sequence":1,"head_sha256":"a"*64,"previous_head_sha256":ZERO},{"schema":CONSISTENCY,"tree_id":"default","sequence":2,"head_sha256":"b"*64,"previous_head_sha256":"c"*64}]
  with self.assertRaises(SplitViewError): verify_consistency(records)
 def test_continuity_exact_four_upstream_digests(self):
  upstream={k:hashlib.sha256(k.encode()).hexdigest() for k in ("boundaryproof","authorityproof","policyproof","executionproof")}
  record={"upstream_digests":dict(upstream)}
  self.assertTrue(verify_continuity(record,upstream)["valid"])
 def test_continuity_digest_substitution_rejected(self):
  upstream={k:hashlib.sha256(k.encode()).hexdigest() for k in ("boundaryproof","authorityproof","policyproof","executionproof")}
  record={"upstream_digests":dict(upstream)}; record["upstream_digests"]["policyproof"]="f"*64
  with self.assertRaises(ContinuityError): verify_continuity(record,upstream)
 def test_missing_continuity_digest_rejected(self):
  with self.assertRaises(ContinuityError): verify_continuity({"upstream_digests":{}},{})
 def test_registry_empty_fails_closed(self):
  r={"schema":REGISTRY,"version":1,"assurance":"SYNTHETIC_TEST_ONLY_NO_PRODUCTION_TRUST","anchors":[],"pinned_fingerprints":[],"revocations":[]}
  with self.assertRaises(AnchorError): verify_registry(r,NOW)
 def test_fuzzed_anchor_fingerprints_rejected(self):
  r,*_=fixture(); rng=random.Random(18018)
  for _ in range(25):
   bad=copy.deepcopy(r); bad["anchors"][2]["fingerprint"]="".join(rng.choice("0123456789abcdef") for _ in range(64))
   with self.assertRaises(IntegrityError): verify_registry(bad,NOW)
 def test_fuzzed_timestamps_fail_closed(self):
  r,_,_,tsa,_=fixture()
  for value in ("",None,"not-a-date","2026-12-16T12:00:00","2026-99-99T00:00:00Z"):
   with self.assertRaises((FreshnessError,TypeError)): parse_time(value)
 def test_audit_redaction_and_tamper_detection(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl"; a=Audit(p); a.append({"event":"trust-check","api_token":"never-store-this","decision":"BLOCK"})
   self.assertNotIn("never-store-this",p.read_text()); self.assertTrue(a.verify()["valid"])
   p.write_text(p.read_text().replace('"decision":"BLOCK"','"decision":"ALLOW"'))
   with self.assertRaises(ValueError): a.verify()
 def test_cli_live_verdict_block(self):
  with tempfile.TemporaryDirectory() as d:
   out=Path(d)/"decision.json"; audit=Path(d)/"audit.jsonl"
   p=subprocess.run([sys.executable,"-m","trustanchorproof","evaluate-live","--out",str(out),"--audit",str(audit)],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True)
   self.assertEqual(p.returncode,2,p.stdout+p.stderr)
   x=json.loads(out.read_text()); self.assertEqual(x["decision"],"BLOCK"); self.assertTrue(verify_decision(x))
   self.assertTrue(Audit(audit).verify()["valid"])
if __name__=="__main__": unittest.main(verbosity=2)
