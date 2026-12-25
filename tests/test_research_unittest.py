import json, tempfile, unittest
from pathlib import Path
import numpy as np
from Main import next_run_dir, normalise_findings, grouped_split, attach_labels
from triage.corpus import positive_matches, audit_annotations
from triage.experiments import measures, holm, run_experiments

class ResearchTests(unittest.TestCase):
    def test_metrics(self):
        m=measures([1,0,1,0],[.9,.8,.7,.6],True); self.assertEqual(m['effort_90'],.75);self.assertEqual(m['false_reviews_90'],1);self.assertEqual(m['precision_10'],.5);self.assertLess(m['brier'],.3)
    def test_holm(self):self.assertEqual(holm({'a':.01,'b':.04}),{'a':.02,'b':.04})
    def test_positive_only(self):
        project={'target':'dataset/a.sol','annotations':[{'category':'reentrancy','lines':[3]}]}; rows=[{'detector_id':'reentrancy-eth','source_file':'dataset/a.sol','source_lines':[3],'label':None},{'detector_id':'reentrancy-eth','source_file':'dataset/a.sol','source_lines':[5],'label':None}];positive_matches(rows,project);self.assertEqual(rows[0]['label'],1);self.assertIsNone(rows[1]['label'])
    def test_lineage(self):
        rows=[{'project_id':f'p{i}-{j}','lineage':f'l{i}'} for i in range(10) for j in range(2)];splits=grouped_split(rows);sets=[{rows[i]['lineage'] for i in s} for s in splits];self.assertFalse(sets[0]&sets[1] or sets[0]&sets[2] or sets[1]&sets[2])
    def test_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            run=next_run_dir(Path(d));out=run_experiments([],run,[]);self.assertEqual(out['E1']['status'],'blocked');self.assertEqual(out['E6']['observed_projects'],0)
    def test_catalog(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.json';p.write_text(json.dumps([{'path':'x.sol','pragma':'0.4.0','vulnerabilities':[{'category':'reentrancy','lines':[3]}]}])); self.assertEqual(audit_annotations(p)['annotations'],1)
    def test_semantic_missing(self):
        rows=normalise_findings({'results':{'detectors':[{'check':'x','elements':[]}]}},{'project_id':'p','commit_sha':'a','solc_version':'0.4.0'});self.assertIsNone(rows[0]['features']['reachable'])
if __name__=='__main__':unittest.main()

class LiveIRTests(unittest.TestCase):
    def test_internal_reachability(self):
        import shutil,subprocess,os
        if not shutil.which('solc') or not shutil.which('slither'): self.skipTest('Live analyzer not installed')
        env=dict(os.environ,SOLC_VERSION='0.4.24')
        if subprocess.run(['solc','--version'],env=env,capture_output=True).returncode: self.skipTest('Required compiler unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'R.sol';p.write_text('pragma solidity 0.4.24; contract R { uint x; function entry() public { inner(); } function inner() internal { x=1; } }')
            ans=subprocess.run([__import__('sys').executable,'-m','triage.semantic_cli',str(p)],env=env,check=True,capture_output=True,text=True);facts=json.loads(ans.stdout);inner=next(x for x in facts if '.inner(' in x['function']);self.assertEqual(inner['features']['external_depth'],1);self.assertEqual(inner['features']['reachable'],1)
