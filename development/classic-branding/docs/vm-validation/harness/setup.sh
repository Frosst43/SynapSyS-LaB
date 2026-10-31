#!/usr/bin/env bash
set -euo pipefail
[[ $(cat /sys/class/dmi/id/sys_vendor) == QEMU ]]
cd /var/tmp/synapsys-lab-qa
printf '%s\n' 'adc57405125be1a56d50b84dfc762a24b6938bddf51fda61e974d669f124435d  synapsys_lab-0.0.0-py3-none-any.whl' | sha256sum -c -
unshare --net /opt/synapsys-lab/bin/pip install --no-index --no-deps --force-reinstall ./synapsys_lab-0.0.0-py3-none-any.whl
/opt/synapsys-lab/bin/pip check
id labqa >/dev/null 2>&1 || useradd --system --create-home --home-dir /home/labqa --shell /usr/sbin/nologin labqa
install -d /usr/local/lib/synapsys-lab-qa
install -m 755 geckodriver /usr/local/lib/synapsys-lab-qa/geckodriver
runuser -u labqa -- env HOME=/home/labqa XDG_DATA_HOME=/home/labqa/.local/share /opt/synapsys-lab/bin/python - <<'PY'
from pathlib import Path
import sqlite3
from synapsys_lab.state import PrivateStateStore
p=Path('/home/labqa/.local/share/synapsys-lab/private-state.sqlite3');assert not p.exists()
s=PrivateStateStore(p);s.initialize()
with sqlite3.connect(p) as c:
 c.execute('INSERT INTO private_state VALUES (?, ?, ?, ?)',('vm-preserved-record',1,'{"text":"registro ficticio de comprobación","value":7}','2026-09-12T00:00:00Z'))
PY
mkdir -p reports
/opt/synapsys-lab/bin/python - <<'PY' > reports/package-integrity.json
from pathlib import Path
import json,hashlib,zipfile,sys,importlib.util
from synapsys_lab.bundle import load_installed_bundle
import synapsys_lab
wheel=Path('synapsys_lab-0.0.0-py3-none-any.whl'); installed=Path(synapsys_lab.__file__).parent.parent
with zipfile.ZipFile(wheel) as z:
 entries=[p for p in z.namelist() if p.startswith('synapsys_lab/') and not p.endswith('/')]
 for name in entries: assert z.read(name)==(installed/name).read_bytes(),name
load_installed_bundle()
assert importlib.util.find_spec('integration') is None
assert not Path('/home/alex/Documentos/DEV/SynapSyS-update').exists()
print(json.dumps({'status':'PASS','wheel_sha256':hashlib.sha256(wheel.read_bytes()).hexdigest(),'installed_files_match_wheel':len(entries),'web_bundle_verified':True,'factory_import_unavailable':True,'factory_source_path_absent':True,'python':sys.version,'package_location':str(Path(synapsys_lab.__file__).parent)},indent=2))
PY
unshare --net bash -c 'ip link set lo up; exec /opt/synapsys-lab/bin/python -m unittest discover -s unit -v' > reports/installed-unit-tests.txt 2>&1
bash start-services.sh
