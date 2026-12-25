"""Repeated warm-cache pipeline timings on actual standalone projects."""
from concurrent.futures import ThreadPoolExecutor
import time,resource
import numpy as np
import pandas as pd
from triage.experiments import seed

def benchmark(projects,run,timeout,repeats):
    from Main import collect_project,next_run_dir
    selected=projects[:3]; records=[]
    if repeats<1 or not selected:raise ValueError('Benchmark requires projects and repetitions')
    for workers in (1,2,4):
        for trial in range(repeats):
            target=next_run_dir(run/'raw_results'/'runtime_trials');start=time.perf_counter();cpu=time.process_time();rng=np.random.default_rng(seed('runtime',workers,trial));order=[selected[i] for i in rng.permutation(len(selected))]
            with ThreadPoolExecutor(max_workers=workers) as pool:results=list(pool.map(lambda p:collect_project(p,target,timeout),order))
            wall=time.perf_counter()-start; count=sum(len(r) for r,_ in results);records.append({'workers':workers,'trial':trial,'projects':len(order),'successful':sum(s['status']=='analysed' for _,s in results),'wall_seconds':wall,'parent_cpu_seconds':time.process_time()-cpu,'parent_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'warnings':count,'warnings_per_second':count/wall,'cache':'warm source/compiler; OS cache uncontrolled'})
    df=pd.DataFrame(records);df.to_csv(run/'tables'/'E6_repeated_runtime.csv',index=False);df.to_parquet(run/'tables'/'E6_repeated_runtime.parquet',index=False)
    summary=[]
    for w,g in df.groupby('workers'):
        a=g.wall_seconds.to_numpy();rng=np.random.default_rng(seed('runtime-ci',w));bs=[np.median(rng.choice(a,len(a),replace=True)) for _ in range(2000)];summary.append({'workers':int(w),'trials':len(a),'median_seconds':float(np.median(a)),'iqr_seconds':float(np.quantile(a,.75)-np.quantile(a,.25)),'p95_seconds':float(np.quantile(a,.95)),'median_ci_low':float(np.quantile(bs,.025)),'median_ci_high':float(np.quantile(bs,.975))})
    pd.DataFrame(summary).to_csv(run/'tables'/'E6_runtime_summary.csv',index=False);return {'status':'partial','trials':len(records),'projects_per_trial':len(selected),'summary':summary,'reason':'Warm-cache three-contract benchmark, not full 50/100/250/500 cold-warm study; parent-only RSS/CPU'}
