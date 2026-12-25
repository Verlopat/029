"""Conservative Slither IR/CFG extraction; missing facts stay unknown."""
from collections import defaultdict, deque
from pathlib import Path

GROUPS={'reach':('reachable','external_depth','entry_count','constructor_only','fallback_reachable'), 'access':('protected_hint','modifier_count'), 'asset':('value_call_count','state_writes','external_before_write','low_level_count','delegate_count','external_count','ir_tainted_target','external_in_cycle'), 'complexity':('cfg_nodes','internal_degree','inheritance_depth','contract_function_count')}
NAMES=tuple(n for g in GROUPS.values() for n in g)

def facts(slither):
    from slither.slithir.operations import HighLevelCall, LowLevelCall, Send, Transfer
    from slither.analyses.data_dependency.data_dependency import is_tainted
    fs=list(dict.fromkeys(f for c in slither.contracts for f in c.functions if f.is_implemented))
    allowed=set(fs); graph={f:{g for x in f.internal_calls if (g:=getattr(x,"function",x)) in allowed} for f in fs}
    depths=defaultdict(list); fall=set()
    for root in fs:
        if root.visibility not in ('public','external') or root.is_constructor: continue
        q=deque([(root,0)]); seen={root}
        while q:
            f,d=q.popleft(); depths[f].append(d)
            if root.is_fallback or root.is_receive: fall.add(f)
            for g in graph[f]-seen: seen.add(g); q.append((g,d+1))
    output=[]
    for f in fs:
        nodes=list(f.nodes); calls={}; writes={n for n in nodes if n.state_variables_written}; taint=0; values=0; low=0; delegate=0
        for n in nodes:
            local=[ir for ir in n.irs if isinstance(ir,(HighLevelCall,LowLevelCall,Send,Transfer))]
            if local: calls[n]=local
            for ir in local:
                low+=isinstance(ir,LowLevelCall); delegate+=str(getattr(ir,'function_name',''))=='delegatecall'
                values+=getattr(ir,'call_value',None) is not None
                dest=getattr(ir,'destination',None)
                if dest is not None: taint+=bool(is_tainted(dest,f))
        def later(n):
            seen=set(); q=deque(n.sons)
            while q:
                x=q.popleft()
                if x in seen: continue
                seen.add(x); q.extend(x.sons)
            return seen
        reach={n:later(n) for n in calls}; mods=[m.name.lower() for m in f.modifiers]
        mapping=f.source_mapping
        output.append({'file':str(mapping.filename.absolute),'start':mapping.start,'length':mapping.length,'function':f.canonical_name,'features':{
            'reachable':int(bool(depths[f])),'external_depth':min(depths[f]) if depths[f] else None,'entry_count':len(depths[f]),'constructor_only':int(f.is_constructor),'fallback_reachable':int(f in fall),
            'protected_hint':int(any('owner' in m or 'role' in m or 'auth' in m for m in mods)), 'modifier_count':len(mods),
            'value_call_count':values,'state_writes':sum(len(n.state_variables_written) for n in nodes),'external_before_write':int(any(reach[n]&writes for n in calls)), 'low_level_count':low,'delegate_count':delegate,'external_count':sum(map(len,calls.values())), 'ir_tainted_target':taint,'external_in_cycle':int(any(n in reach[n] for n in calls)),
            'cfg_nodes':len(nodes),'internal_degree':len(graph[f]),'inheritance_depth':len(f.contract.inheritance),'contract_function_count':len(f.contract.functions)}})
    return output

def attach(rows, records, root):
    for r in rows:
        target=(Path(root)/r['source_file']).resolve(); p=r.get('source_start')
        candidates=[x for x in records if Path(x['file']).resolve()==target and p is not None and x['start']<=p<x['start']+x['length']]
        r['features'].update(dict.fromkeys(NAMES,None))
        if candidates:
            x=min(candidates,key=lambda x:x['length']); r['features'].update(x['features']); r['function_name']=x['function']
