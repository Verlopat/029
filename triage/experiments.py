"""Predeclared ranking experiments; unsupported tasks report an explicit block."""
import json, hashlib, time, resource
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, ndcg_score, brier_score_loss
from scipy.stats import wilcoxon
from triage.semantic import GROUPS

MASTER=20261002

def seed(*parts): return int.from_bytes(hashlib.sha256('|'.join(map(str,(MASTER,*parts))).encode()).digest()[:4],'big')

def measures(y,s,probability=False):
    y=np.asarray(y,dtype=int); s=np.asarray(s); n=len(y); positives=int(y.sum()); order=np.argsort(-s,kind='stable'); ranked=y[order]; out={}
    for k in (10,25,50,100):
        cut=min(k,n); out[f'precision_{k}']=float(ranked[:cut].mean()) if cut else None;out[f'recall_{k}']=float(ranked[:cut].sum()/positives) if positives else None
        out[f'ndcg_{k}']=float(ndcg_score(y[None,:],s[None,:],k=k)) if n>1 and positives else None
    out['average_precision']=float(average_precision_score(y,s)) if positives else None
    for t in (80,90,95):
        count=int(np.searchsorted(np.cumsum(ranked),np.ceil(positives*t/100)))+1 if positives else None
        out[f'effort_{t}']=count/n if count else None;out[f'false_reviews_{t}']=count-int(ranked[:count].sum()) if count else None
    if probability:
        out['brier']=float(brier_score_loss(y,s)); out['ece']=sum(float(mask.mean())*abs(float(y[mask].mean()-s[mask].mean())) for i in range(10) if (mask:=(np.minimum((s*10).astype(int),9)==i)).any())
    return out

def fit(X,y,tr,dv,te,cols,nonlinear=False,cal=True,random_state=MASTER):
    numeric=[c for c in cols if c!='detector_id' and X.iloc[tr][c].notna().any()]; cats=['detector_id'] if 'detector_id' in cols else []
    parts=[]
    if numeric: parts.append(('numeric',Pipeline([('impute',SimpleImputer(strategy='median',add_indicator=True)),('scale',StandardScaler())]),numeric))
    if cats: parts.append(('categorical',OneHotEncoder(handle_unknown='ignore',sparse_output=False),cats))
    if not parts: raise ValueError('No observed training features')
    clf=HistGradientBoostingClassifier(class_weight='balanced',random_state=random_state, max_iter=100) if nonlinear else LogisticRegression(class_weight='balanced',random_state=random_state,max_iter=1500)
    model=Pipeline([('prep',ColumnTransformer(parts,sparse_threshold=0)),('clf',clf)]).fit(X.iloc[tr],y[tr]); score=model.predict_proba(X.iloc[te])[:,1]
    if not cal:return score
    val=np.clip(model.predict_proba(X.iloc[dv])[:,1],1e-8,1-1e-8); p=LogisticRegression(random_state=random_state).fit(np.log(val/(1-val))[:,None],y[dv]); score=np.clip(score,1e-8,1-1e-8)
    if p.coef_[0,0]<0: raise ValueError('Calibration reverses ranking; validation evidence insufficient')
    return p.predict_proba(np.log(score/(1-score))[:,None])[:,1]

def holm(ps):
    m=len(ps); out={}; running=0
    for i,(k,p) in enumerate(sorted(ps.items(),key=lambda z:z[1])): running=max(running,min(1,(m-i)*p));out[k]=running
    return out

def paired(records):
    table=pd.DataFrame(records); out=[]; ps={}
    if table.empty:return out
    for name in sorted(set(table.method)-{'P1'}):
        a=table[table.method=='P1'].set_index('project_id')['average_precision'];b=table[table.method==name].set_index('project_id')['average_precision'];d=(a-b).dropna().to_numpy()
        if not len(d):continue
        rng=np.random.default_rng(seed('bootstrap',name)); boot=np.array([rng.choice(d,len(d),replace=True).mean() for _ in range(2000)]);obs=abs(d.mean());perm=np.array([abs((d*rng.choice([-1,1],len(d))).mean()) for _ in range(9999)]);p=(1+int((perm>=obs-1e-12).sum()))/10000;ps[name]=p
        out.append({'method':name,'paired_projects':len(d),'mean_difference':float(d.mean()),'median_difference':float(np.median(d)),'ci_low':float(np.quantile(boot,.025)),'ci_high':float(np.quantile(boot,.975)),'permutation_p':p})
    adjusted=holm(ps)
    for r in out:r['holm_p']=adjusted[r['method']]
    return out

def save(run,name,records):
    df=pd.DataFrame(records);df.to_csv(run/'tables'/f'{name}.csv',index=False)
    try:df.to_parquet(run/'tables'/f'{name}.parquet',index=False)
    except ImportError:pass

def run_experiments(rows,run,statuses):
    from Main import grouped_split,rank_baselines
    result={f'E{i}':{'status':'blocked','reason':'Requires evidence-backed data or independent measurements'} for i in range(1,8)}
    result['E4']['reason']='Requires two independent blinded reviewers';result['E5']['reason']='Optional Mythril mapped subset not supplied'
    save(run,'E6_observed_project_timings',statuses)
    times=[x['elapsed_seconds'] for x in statuses if x.get('status')=='analysed'];result['E6']={'status':'partial','observed_projects':len(times),'median_seconds':float(np.median(times)) if times else None,'peak_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'reason':'Observed single-pass timings only; repeated cold/warm and worker-count trials not performed'}
    labeled=[r for r in rows if r['label'] is not None]; primary=[r for r in labeled if r.get('label_confidence')=='high']
    if len({r['label'] for r in primary})<2:
        for k in ('E1','E2','E3','E7'):result[k]['reason']='High-confidence positive and negative warning labels absent'
        return result
    def dataset(items):
        X=pd.DataFrame([{**r['features'],'detector_id':r['detector_id']} for r in items]);y=np.array([r['label'] for r in items]);tr,dv,te=grouped_split(items)
        if any(len(set(y[i]))<2 for i in (tr,dv,te)): raise ValueError('Both classes required in each lineage-disjoint partition')
        return X,y,np.array(tr),np.array(dv),np.array(te)
    try:X,y,tr,dv,te=dataset(primary)
    except ValueError as e:
        for k in ('E1','E2','E3','E7'):result[k]['reason']=str(e)
        return result
    cols=list(X); test=[primary[i] for i in te]; base=rank_baselines(test); scores={'B1':base['severity'],'B2':base['detector_priority'],'B4':base['context_rule']}
    scores['P1']=fit(X,y,tr,dv,te,cols);scores['B6']=np.mean([fit(X,y,tr,dv,te,cols,True,random_state=seed('B6',i)) for i in range(5)],axis=0);scores['B3']=np.mean([np.random.default_rng(seed('B3',i)).random(len(te)) for i in range(5)],axis=0)
    def evaluate_scores(scores,experiment):
        data=[]; warning=[]; groups=np.array([r['project_id'] for r in test]); ids=[r['warning_id'] for r in test]
        for name,s in scores.items():
            for i,v in enumerate(s):warning.append({'method':name,'project_id':groups[i],'warning_id':ids[i],'label':int(y[te][i]),'score':float(v)})
            for g in sorted(set(groups)):
                m=groups==g; data.append({'method':name,'project_id':g,**measures(y[te][m],s[m],name.startswith(('P','A')) or name=='B6')})
        save(run,experiment+'_warning_scores',warning);save(run,experiment+'_project_metrics',data);save(run,experiment+'_paired',paired(data));save(run,experiment+'_pooled',[{'method':k,**measures(y[te],v,k.startswith(('P','A')) or k=='B6')} for k,v in scores.items()]);return len(data)
    result['E1']={'status':'executed','project_method_rows':evaluate_scores(scores,'E1')}
    omit={'A1':set(GROUPS['reach'])|{'external_visibility_heuristic'},'A2':set(GROUPS['access'])|{'access_control_heuristic','reentrancy_guard_heuristic'},'A3':set(GROUPS['asset'])|{'asset_flow_heuristic','external_call_heuristic','delegatecall_heuristic'},'A4':{'compiler_checked_arithmetic_heuristic','unchecked_heuristic'},'A5':{'upgrade_heuristic'},'A6':{'test_presence_heuristic'},'A7':set(cols)-{'impact_score','confidence_score','duplicate_count','detector_id'}}
    abl={'P1':scores['P1'],'A8':fit(X,y,tr,dv,te,cols,cal=False)}
    for name,drop in omit.items():abl[name]=fit(X,y,tr,dv,te,[c for c in cols if c not in drop])
    result['E2']={'status':'partial','project_method_rows':evaluate_scores(abl,'E2'),'reason':'A10 raw duplicates not retained as independent evidence'}
    sub=[]; versions=np.array([tuple(map(int,r['solc_version'].split('.')[:2]))>=(0,8) for r in test]);
    for name,m in [('pre_0.8',~versions),('0.8_plus',versions),('arithmetic',np.array(['arithmetic' in r['detector_id'] for r in test])),('unchecked',np.array([bool(r['features'].get('unchecked_heuristic')) for r in test]))]:
        if m.any():sub.append({'group':name,'warnings':int(m.sum()),**measures(y[te][m],scores['P1'][m],True)})
    for detector in sorted(set(X.detector_id)):
        tr2=tr[X.iloc[tr].detector_id.to_numpy()!=detector];dv2=dv[X.iloc[dv].detector_id.to_numpy()!=detector];te2=te[X.iloc[te].detector_id.to_numpy()==detector]
        if len(te2) and len(set(y[tr2]))==len(set(y[dv2]))==2:
            sub.append({'group':'held_detector:'+detector,'warnings':len(te2),**measures(y[te2],fit(X,y,tr2,dv2,te2,cols),True)})
    from sklearn.model_selection import train_test_split
    try:
        rt,rest=train_test_split(np.arange(len(y)),test_size=.4,stratify=y,random_state=seed('A9'))
        rv,re=train_test_split(rest,test_size=.5,stratify=y[rest],random_state=seed('A9','dev'))
        rr=fit(X,y,rt,rv,re,cols);sub.append({'group':'random_row_negative_control','warnings':len(re),**measures(y[re],rr,True)})
    except ValueError as exc:sub.append({'group':'random_row_negative_control','blocked':str(exc)})
    save(run,'E3_subgroups',sub);result['E3']={'status':'partial','subgroups':len(sub),'reason':'Subgroup estimates are descriptive without cluster intervals; held-detector exclusions assessed when feasible'}
    policies={'high':primary,'high_medium':[r for r in labeled if r.get('label_confidence') in ('high','medium')],'without_manual':[r for r in primary if r.get('label_source')!='manual']};sensitivity=[]
    for name,items in policies.items():
        try:xx,yy,tt,dd,ee=dataset(items);p=fit(xx,yy,tt,dd,ee,list(xx));sensitivity.append({'policy':name,'warnings':len(ee),**measures(yy[ee],p,True)})
        except ValueError as exc:sensitivity.append({'policy':name,'blocked':str(exc)})
    save(run,'E7_sensitivity',sensitivity);result['E7']={'status':'partial','policies':len(sensitivity),'reason':'Policy subsets may change split; no paired inference across changing populations'}
    return result
