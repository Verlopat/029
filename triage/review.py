"""Blinded review template and analysis of two distinct human ratings."""
import csv,json,math
from collections import defaultdict
from sklearn.metrics import cohen_kappa_score
from triage.experiments import seed
import numpy as np

def prepare_review(rows,run):
    rng=np.random.default_rng(seed('review')); order=rng.permutation(len(rows))[:300]
    with (run/'tables'/'warning_annotation_template.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['warning_id','project_id','detector','source_file','source_lines','reviewer_id','label','confidence','evidence_ref']);
        for i in order:
            r=rows[i];w.writerow([r['warning_id'],r['project_id'],r['detector_id'],r['source_file'],json.dumps(r['source_lines']),'','','',''])
    # Explanation review is sampled from held-out predictions, independent of warning annotation.
    ranked=run/'processed_results'/'ranked_test_warnings.csv'
    if not ranked.exists():return
    with ranked.open() as f: candidates=list(csv.DictReader(f))
    bins=defaultdict(list)
    for r in candidates:bins[(float(r['score'])>=.5,r['label'])].append(r)
    with (run/'tables'/'explanation_review_template.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['warning_id','reviewer_id','evidence_agrees','action_appropriate','evidence_ref'])
        for b in sorted(bins):
            for i in rng.permutation(len(bins[b]))[:75]:
                for _ in range(2):w.writerow([bins[b][i]['warning_id'],'','','',''])

def score_review(path,run):
    grouped=defaultdict(dict)
    with open(path) as f:
        for r in csv.DictReader(f):
            if not r['reviewer_id'] or not r['evidence_ref'] or r['evidence_agrees'] not in ('0','1') or r['action_appropriate'] not in ('0','1'):raise ValueError('Each independent rating requires identity, binary decisions and evidence')
            if r['reviewer_id'] in grouped[r['warning_id']]:raise ValueError('Duplicate reviewer')
            grouped[r['warning_id']][r['reviewer_id']]=r
    if not grouped or any(len(x)!=2 for x in grouped.values()):raise ValueError('Exactly two reviewers per warning required')
    reviewers=set().union(*(set(x) for x in grouped.values()))
    if len(reviewers)!=2:raise ValueError('Same two reviewers required for Cohen kappa')
    a,b=sorted(reviewers); x=[int(r[a]['evidence_agrees']) for r in grouped.values()];y=[int(r[b]['evidence_agrees']) for r in grouped.values()];n=len(x);k=float(cohen_kappa_score(x,y));p=(sum(x)+sum(y))/(2*n);z=1.96;den=1+z*z/(2*n);center=(p+z*z/(4*n))/den;half=z*math.sqrt(p*(1-p)/(2*n)+z*z/(16*n*n))/den
    # Wilson interval across ratings is descriptive; paired ratings are not independent.
    out={'status':'reviewed','warnings':n,'reviewers':2,'raw_reviewer_agreement':sum(i==j for i,j in zip(x,y))/n,'evidence_rating_fraction':p,'descriptive_wilson_interval':[center-half,center+half],'cohen_kappa':k if math.isfinite(k) else None,'action_appropriate_fraction':sum(int(r[q]['action_appropriate']) for r in grouped.values() for q in (a,b))/(2*n)}
    (run/'metrics'/'E4_review.json').write_text(json.dumps(out,indent=2));return out
