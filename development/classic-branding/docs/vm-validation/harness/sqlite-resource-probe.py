from pathlib import Path
import os,sys,json,zipfile,hashlib,gc,warnings
wheel=next(Path('/wheels').glob('*.whl'))
expected='adc57405125be1a56d50b84dfc762a24b6938bddf51fda61e974d669f124435d'
assert hashlib.sha256(wheel.read_bytes()).hexdigest()==expected
root=Path('/tmp/lab-package');root.mkdir()
with zipfile.ZipFile(wheel) as z:z.extractall(root)
sys.path.insert(0,str(root))
from synapsys_lab.state import PrivateStateStore
p=Path('/tmp/lab-state/private-state.sqlite3');store=PrivateStateStore(p);store.initialize();gc.collect()
def open_db_fds():
 result=[]
 for x in Path('/proc/self/fd').iterdir():
  try:
   if str(p) in os.readlink(x):result.append(x.name)
  except FileNotFoundError:pass
 return len(result)
gc.disable()
try:
 before=open_db_fds()
 for _ in range(20): assert store.status_payload('1','0.0.0')['health']['status']=='ok'
 after=open_db_fds()
 with warnings.catch_warnings(record=True) as observed:
  warnings.simplefilter('always',ResourceWarning);gc.collect()
 count=sum('unclosed database' in str(w.message) for w in observed)
 # WarningMessage.source retains the connection; release captured warnings first.
 observed.clear();gc.collect();closed_after_gc=open_db_fds()
 assert after-before==20 and count==20 and closed_after_gc==before
 result={'finding':'LAB-VM-01','status':'CONFIRMED_RESOURCE_LIFETIME_ISSUE','wheel_sha256':expected,'python':sys.version,'external_network':'none','probe_input':'exact wheel extracted in a fresh container; no source checkout','conditions':'GC temporarily disabled to measure deterministic connection ownership; restored in finally','status_calls':20,'open_database_fds_before':before,'open_database_fds_after_calls':after,'open_database_fds_after_explicit_gc':closed_after_gc,'unclosed_database_resource_warnings':count,'data_loss_observed':False,'product_source_changed':False}
 print(json.dumps(result,indent=2))
finally:gc.enable()
