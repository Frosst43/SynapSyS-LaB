from pathlib import Path
import urllib.request,urllib.error,json,time,base64,sqlite3,sys
out=Path('/var/tmp/synapsys-lab-qa/reports');out.mkdir(exist_ok=True)
mode=sys.argv[1] if len(sys.argv)>1 else 'initial'
def request(method,url,data=None,headers={}):
 body=None if data is None else json.dumps(data).encode()
 h={'Content-Type':'application/json',**headers}
 try:
  with urllib.request.urlopen(urllib.request.Request(url,data=body,method=method,headers=h),timeout=45) as r:return r.status,json.load(r)
 except urllib.error.HTTPError as e:return e.code,json.load(e)
def driver(method,path,data=None):
 code,value=request(method,'http://127.0.0.1:4444'+path,data)
 assert code<400,(code,value)
 return value.get('value')
def api(path='/api/v1/status',data=None,headers={}):return request('GET' if data is None else 'POST','http://127.0.0.1:8765'+path,data,headers)
def snapshot():
 c=sqlite3.connect('file:/home/labqa/.local/share/synapsys-lab/private-state.sqlite3?mode=ro',uri=True)
 try:return {t:c.execute('SELECT * FROM '+t).fetchall() for t in ['private_state','migration_history','audit_events','app_metadata']}
 finally:c.close()
for _ in range(60):
 try:
  if api()[0]==200:break
 except OSError:pass
 time.sleep(.25)
else:raise RuntimeError('Lab did not start')
session=driver('POST','/session',{'capabilities':{'alwaysMatch':{'browserName':'firefox','moz:firefoxOptions':{'binary':'/usr/bin/firefox-esr','args':['-headless']}}}})
sid=session['sessionId'];base='/session/'+sid
try:
 driver('POST',base+'/timeouts',{'script':30000,'pageLoad':30000,'implicit':0})
 driver('POST',base+'/window/rect',{'width':1280,'height':900})
 driver('POST',base+'/url',{'url':'http://127.0.0.1:8765/'})
 def js(s):return driver('POST',base+'/execute/sync',{'script':s,'args':[]})
 for _ in range(40):
  if js('return document.documentElement.dataset.uiReady')=='true':break
  time.sleep(.2)
 else:raise RuntimeError('UI failed to become ready')
 assert js("return document.querySelector('.product-logo svg path') !== null")
 before=snapshot()
 checks={'packaged_emblem_visible':True,'initial_health':api()[1]['health']['status']=='ok'}
 if mode=='initial':
  assert api()[1]['migration_status']['schema_version']==1
  source=Path('/var/tmp/synapsys-lab-qa/firefox.acceptance.mjs').read_text().replace('export async function','async function')
  result=driver('POST',base+'/execute/async',{'script':source+'\nconst done=arguments[arguments.length-1];runFirefoxAcceptance(window).then(result=>done({ok:true,result}),error=>done({ok:false,error:String(error),stack:error.stack}));','args':[]})
  assert result['ok'],result
  checks['firefox_full_ui_scenario']=result['result']
  after=snapshot()
  assert len(after['private_state'])==1
  assert before['private_state'][0][0]==after['private_state'][0][0]
  assert before['private_state'][0][2:]==after['private_state'][0][2:]
  assert after['private_state']==before['private_state']
  checks['private_records_preserved_exactly']=True
  code,rejected=api('/api/v1/updates/confirm',{'migration_id':'foundation-v1-to-v2','plan_identity':'0'*64})
  assert code==200 and rejected['outcome']=='rejected' and snapshot()==after
  checks['wrong_plan_identity_rejected_without_mutation']=True
  code,badhost=api(headers={'Host':'outside.example'})
  assert code==403 and snapshot()==after
  checks['non_loopback_host_rejected_without_mutation']=True
  (out/'expected-state.json').write_text(json.dumps(after,indent=2)+'\n')
 else:
  expected=json.loads((out/'expected-state.json').read_text())
  assert json.loads(json.dumps(before))==expected
  status=api()[1];assert status['migration_status']['schema_version']==2 and status['migration_status']['applied_count']==1
  assert js("return document.getElementById('schema-version').textContent.trim()")=='2'
  assert js("return document.getElementById('health-status').textContent.trim()")=='ok'
  checks['full_state_preserved']=True
  checks['UI_restored_schema_and_health']=True
 checks['all_browser_resources_same_origin']=js("return performance.getEntriesByType('resource').every(r => new URL(r.name,location.href).origin === location.origin)")
 assert checks['all_browser_resources_same_origin']
 (out/f'firefox-{mode}.png').write_bytes(base64.b64decode(driver('GET',base+'/screenshot')))
 report={'status':'PASS','phase':mode,'browser':{'name':session['capabilities']['browserName'],'version':session['capabilities']['browserVersion']},'checks':checks,'api_status':api()[1]}
 (out/f'firefox-{mode}.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
finally:driver('DELETE',base)
