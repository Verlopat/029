"""Actual measured catalog summaries and independently accessible charts."""
import csv,json
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

def catalog_report(a,run):
    (run/'metrics'/'catalog.json').write_text(json.dumps(a,indent=2))
    for key in ('categories','compiler_versions'):
        data=a[key]
        with (run/'tables'/f'{key}.csv').open('w',newline='') as f:
            w=csv.writer(f);w.writerow([key,'count']);w.writerows(sorted(data.items()))
        items=sorted(data.items(),key=lambda x:x[1]); fig,ax=plt.subplots(figsize=(7,4.2));ax.barh([x[0].replace('_',' ') for x in items],[x[1] for x in items],color='#317887');ax.set_xlabel('Vulnerability annotations' if key=='categories' else 'Contracts');fig.tight_layout();fig.savefig(run/'figures'/f'{key}.png',dpi=300);plt.close(fig)
