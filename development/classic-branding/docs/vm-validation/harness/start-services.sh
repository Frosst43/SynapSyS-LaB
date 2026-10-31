#!/usr/bin/env bash
set -euo pipefail
[[ $(cat /sys/class/dmi/id/sys_vendor) == QEMU ]]
ip netns list | grep -q '^synapsys-lab-qa\b' || ip netns add synapsys-lab-qa
ip -n synapsys-lab-qa link set lo up
if ! systemctl is-active --quiet synapsys-lab-qa.service; then
systemd-run --unit=synapsys-lab-qa --uid=labqa --property=WorkingDirectory=/home/labqa --property=NetworkNamespacePath=/run/netns/synapsys-lab-qa --property=InaccessiblePaths=/opt/synapsys --property=ProtectSystem=strict --property=ReadWritePaths=/home/labqa --property=PrivateTmp=yes --setenv=HOME=/home/labqa --setenv=XDG_DATA_HOME=/home/labqa/.local/share --setenv=PYTHONNOUSERSITE=1 /opt/synapsys-lab/bin/synapsys-lab
fi
if ! systemctl is-active --quiet synapsys-lab-qa-browser.service; then
systemd-run --unit=synapsys-lab-qa-browser --uid=labqa --property=WorkingDirectory=/home/labqa --property=NetworkNamespacePath=/run/netns/synapsys-lab-qa --property=InaccessiblePaths=/opt/synapsys --property=PrivateTmp=yes --setenv=HOME=/home/labqa --setenv=MOZ_HEADLESS=1 /usr/local/lib/synapsys-lab-qa/geckodriver --binary /usr/bin/firefox-esr --host 127.0.0.1 --port 4444
fi
