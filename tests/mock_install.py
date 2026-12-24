"""Offline installer rollback tests; all privileged commands and paths mocked.
Never run as root. No actual install, network, PF or launchd changes.
"""
from pathlib import Path
import os, subprocess, tempfile, sys
assert os.geteuid()!=0
source=(Path(sys.argv[1]).resolve()/'Contents/Resources/Payload' if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/'macos/Payload')
for scenario in ('candidate-fail','health-fail','bootstrap-fail','rollback-stop-fail','success'):
 with tempfile.TemporaryDirectory(prefix='zport-installtest.') as tmp:
  d=Path(tmp); parent=d/'Application Support'; parent.mkdir(); base=parent/'ZapretPort'; base.mkdir(); launch=d/'LaunchDaemons'; launch.mkdir(); plist=launch/'local.yokich.zapretport.plist'; plist.write_text('old plist')
  incoming=d/'zapretport.stage'; incoming.mkdir(); (incoming/'bin').mkdir(); (incoming/'bin/zport-engine').touch()
  (base/'io.github.flowseal.zapretmac.plist.in').write_text('old template'); (base/'VERSION').write_text('old'); (base/'old-only').write_text('old retained'); (base/'health.sh').write_text('#!/bin/sh\nexit 0\n'); (base/'health.sh').chmod(0o755)
  for n in ('ipset-any.txt','ipset-none.txt'): (incoming/n).touch()
  (incoming/'VERSION').write_text('new'); (incoming/'io.github.flowseal.zapretmac.plist.in').write_text('new @DATA_ROOT@')
  (incoming/'health.sh').write_text('#!/bin/sh\nexit '+('1' if scenario in ('health-fail','rollback-stop-fail') else '0')+'\n')
  (incoming/'run.sh').write_text('#!/bin/sh\nexit 0\n'); (incoming/'lifecycle.sh').write_text('operation_guard() { :; }\nhealthy_engine() { return 1; }\n')
  count=d/'stop-count'; count.write_text('0\n')
  (incoming/'stop.sh').write_text(f'#!/bin/sh\nn=$(cat "{count}"); n=$((n+1)); echo "$n" >"{count}"\n'+('test "$n" -lt 2\n' if scenario=='rollback-stop-fail' else 'exit 0\n'))
  commands=d/'mock';commands.mkdir()
  def script(name,body):
   p=commands/name;p.write_text('#!/bin/sh\n'+body);p.chmod(0o755);return str(p)
  uid=script('id','if [ "$#" -gt 1 ]; then echo 501; else echo 0; fi\n')
  stat=script('stat','case "$2" in %u) echo 0;; %u:%Lp) echo 0:700;; *) exit 1;; esac\n')
  pgrep=script('pgrep','exit 1\n'); iface=script('ifconfig','exit 1\n'); chown=script('chown','exit 0\n')
  ctl=script('launchctl','case "$1" in print) exit 1;; bootstrap) exit '+('1' if scenario=='bootstrap-fail' else '0')+';; *) exit 0;; esac\n')
  plutil=script('plutil',f'''case "$1:$2" in -extract:Label) echo local.yokich.zapretport;; -extract:ProgramArguments.0) echo '{base}/run.sh';; -lint:-) cat >/dev/null;; *) exit 1;; esac\n''')
  # Only controlled temp-tree copies; no real rsync or system paths.
  rsync=script('rsync',('exit 1\n' if scenario=='candidate-fail' else 'shift; cp -R "$1". "$2"\n'))
  replacements={'/usr/bin/id':uid,'/usr/bin/stat':stat,'/usr/bin/pgrep':pgrep,'/sbin/ifconfig':iface,'/usr/sbin/chown':chown,'/bin/launchctl':ctl,'/usr/bin/plutil':plutil,'/usr/bin/rsync':rsync,"BASE='/Library/Application Support/ZapretPort'":f"BASE='{base}'","PARENT='/Library/Application Support'":f"PARENT='{parent}'",'/Library/LaunchDaemons/':str(launch)+'/', '/private/var/tmp/zapretport.*':str(d/'zapretport.')+'*'}
  text=(source/'install.sh').read_text()
  for old,new in replacements.items():text=text.replace(old,new)
  for forbidden in ('/bin/launchctl','/sbin/ifconfig','/usr/sbin/chown',"BASE='/Library/Application Support", "PARENT='/Library/Application Support",'/Library/LaunchDaemons/','/var/run/','/usr/bin/rsync'):
   assert forbidden not in text,(forbidden,scenario)
  inst=incoming/'install.sh';inst.write_text(text)
  r=subprocess.run(['/bin/sh',str(inst),str(incoming),'/Users/test/Library/Application Support/ZapretPort'],capture_output=True,text=True,timeout=10)
  backups=list(parent.glob('.zapretport-backup.*'))
  if scenario=='success':
   assert r.returncode==0 and (base/'VERSION').read_text()=='new' and plist.read_text().startswith('new ') and not backups,(r.stderr,r.stdout)
  elif scenario=='rollback-stop-fail':
   assert r.returncode!=0 and (base/'VERSION').read_text()=='new' and len(backups)==1 and (backups[0]/'payload/VERSION').read_text()=='old' and (backups[0]/'service.plist').read_text()=='old plist',(r.stderr,r.stdout)
  else:
   assert r.returncode!=0 and (base/'VERSION').read_text()=='old' and (base/'old-only').read_text()=='old retained' and plist.read_text()=='old plist' and not backups,(r.stderr,r.stdout)
   if scenario=='candidate-fail': assert count.read_text().strip()=='0'
  print('transactional install',scenario,'PASS')
