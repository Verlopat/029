"""Pinned benchmark acquisition and positive-only evidence mapping."""
import collections, hashlib, json, os, re, subprocess
from pathlib import Path

URL = 'https://github.com/smartbugs/smartbugs-curated.git'
REV = '230e649123477eff332742a59a1c7cc6dc286cab'
CATEGORY = {'reentrancy-eth':'reentrancy','reentrancy-no-eth':'reentrancy',
            'unchecked-lowlevel':'unchecked_low_level_calls','unchecked-send':'unchecked_low_level_calls',
            'tx-origin':'access_control','suicidal':'access_control','arbitrary-send-eth':'access_control',
            'weak-prng':'bad_randomness','timestamp':'time_manipulation'}

def audit_annotations(path):
    p=Path(path); raw=p.read_bytes(); data=json.loads(raw)
    if not isinstance(data,list) or not data: raise ValueError('Empty annotation catalog')
    paths=set(); cats=collections.Counter(); comp=collections.Counter(); sites=0
    for item in data:
        name=item['path']; version=item['pragma']
        if name in paths or not re.fullmatch(r'\d+\.\d+\.\d+',version): raise ValueError('Invalid or duplicate catalog item')
        if Path(name).is_absolute() or '..' in Path(name).parts: raise ValueError('Unsafe source path')
        paths.add(name); comp[version]+=1
        for v in item['vulnerabilities']:
            if not v['lines'] or any(not isinstance(n,int) or n<1 for n in v['lines']): raise ValueError('Invalid annotation lines')
            cats[v['category']]+=1; sites+=len(v['lines'])
    return {'source':URL,'revision':REV,'annotation_sha256':hashlib.sha256(raw).hexdigest(),'contracts':len(paths),'annotations':sum(cats.values()),'annotated_line_occurrences':sites,'categories':dict(cats),'compiler_versions':dict(comp),'label_scope':'positive vulnerability locations; unmatched warnings remain unknown'}

def acquire(cache, limit):
    root=Path(cache).resolve(); root.parent.mkdir(parents=True,exist_ok=True)
    if not root.exists():
        subprocess.run(['git','clone','--no-checkout',URL,str(root)],check=True,timeout=300)
        subprocess.run(['git','checkout','--detach',REV],cwd=root,check=True,timeout=120)
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    if head!=REV or subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=root,text=True).strip(): raise ValueError('Pinned corpus checkout is dirty or mismatched')
    data=json.loads((root/'vulnerabilities.json').read_text()); audit_annotations(root/'vulnerabilities.json')
    # Balanced deterministic interleaving by category; no use of model outcomes.
    buckets=collections.defaultdict(list)
    for item in sorted(data,key=lambda x:x['path']): buckets[item['vulnerabilities'][0]['category']].append(item)
    ordered=[]
    while any(buckets.values()):
        for k in sorted(buckets):
            if buckets[k]: ordered.append(buckets[k].pop(0))
    projects=[]
    for item in ordered[:limit]:
        target=item['path']; version=item['pragma']
        projects.append({'project_id':hashlib.sha256(target.encode()).hexdigest()[:16], 'commit_sha':REV,'repo_url':URL,'license':'Apache-2.0 (repository; check original source terms)', 'source_path':str(root),'target':target,'solc_version':version,'lineage':item.get('source') or target,'annotations':item['vulnerabilities'],'compiler_select':True})
    return projects

def positive_matches(rows, project):
    for r in rows:
        category=CATEGORY.get(r['detector_id']); target=project.get('target','')
        if not category or not target: continue
        locations=r.get('warning_locations') or [{'file':r.get('source_file',''),'lines':r.get('source_lines',[]),'type':'node'}]
        # Function/contract-sized spans are insufficient for exact location matching.
        lines={n for loc in locations if loc['type'] not in ('function','contract') and loc['file'].replace('\\','/').endswith(target) for n in loc['lines']}
        matches=[a for a in project.get('annotations',[]) if a['category']==category and set(a['lines']) & lines]
        if matches:
            r['label']=1; r['label_confidence']='high'; r['label_source']='benchmark'; r['label_provenance']={'revision':REV,'path':target,'matching_annotations':matches,'rule':'exact category and line intersection; not independent exploit validation'}
