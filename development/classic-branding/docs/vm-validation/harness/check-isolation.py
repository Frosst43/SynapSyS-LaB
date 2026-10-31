from pathlib import Path
import os,subprocess,json
root=Path('/var/tmp/synapsys-lab-qa/reports')
pid=int(subprocess.check_output(['systemctl','show','-p','MainPID','--value','synapsys-lab-qa.service']))
interfaces=json.loads(subprocess.check_output(['ip','-n','synapsys-lab-qa','-j','addr']))
routes=json.loads(subprocess.check_output(['ip','-n','synapsys-lab-qa','-j','route']))
checks={'only_loopback_network':{x['ifname'] for x in interfaces}=={'lo'},'no_external_route':not routes,'factory_path_masked':subprocess.run(['nsenter','-t',str(pid),'-m','runuser','-u','labqa','--','test','-r','/opt/synapsys/bin/python']).returncode!=0,'factory_source_absent':not Path('/home/alex/Documentos/DEV/SynapSyS-update').exists(),'process_in_private_network_namespace':os.readlink(f'/proc/{pid}/ns/net')!=os.readlink('/proc/1/ns/net')}
assert all(checks.values()),checks
report={'status':'PASS','checks':checks,'network_interfaces':interfaces,'routes':routes,'systemd_properties':subprocess.check_output(['systemctl','show','synapsys-lab-qa.service','-p','User','-p','NetworkNamespacePath','-p','InaccessiblePaths','-p','ProtectSystem','-p','ReadWritePaths'],text=True)}
(root/'runtime-isolation.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
