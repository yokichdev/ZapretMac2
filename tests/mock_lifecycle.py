"""Mock-only lifecycle regression, portable to Linux and macOS.
Every privileged binary/path is replaced; never run as root or reach network.
"""
import pathlib, subprocess, tempfile, os, sys
assert os.geteuid() != 0, 'Mock lifecycle test must run unprivileged'
source = (pathlib.Path(sys.argv[1]).resolve()/'Contents/Resources/Payload' if len(sys.argv)>1
          else pathlib.Path(__file__).resolve().parents[1]/'macos/Payload')
with tempfile.TemporaryDirectory(prefix='zport-lifetest.') as q:
 d=pathlib.Path(q); b=d/'bin'; b.mkdir(); fake=d/'installed'; fake.mkdir(); (fake/'health.sh').touch(); (fake/'health.sh').chmod(0o755); (fake/'VERSION').write_text('0.1.4'); (d/'VERSION').write_text('0.1.4')
 state=d/'state'; state.write_text('running'); mode=d/'mode'; mode.write_text('good'); token=d/'token'; token.write_text('17171717\n'); owner=d/'owner'; owner.write_text('22222\n'); rules=d/'rules'; plist=d/'service.plist'; plist.touch(); engine_uid=d/'engine_uid'; engine_uid.write_text('2147483647'); session=d/'test-session'; stamp=d/'stamp'; stamp.write_text('0 Thu Dec 24 22:00:00 2026'); operation=d/'operation-lock'
 canonical='\n'.join(f'pass out quick on en0 route-to (utun50 10.77.0.2) inet proto {proto} from any to ! <zport_bypass4> port {port} user > 0 no state' for proto, ports in [('tcp',['= 80','= 443','= 2053','= 2083','= 2087','= 2096','= 8443']),('udp',['= 443','19294:19344','50000:50100'])] for port in ports)+'\n'; rules.write_text(canonical)
 def f(name,body):
  p=b/name; p.write_text('#!/bin/sh\n'+body); p.chmod(0o755); return p
 launch=f('launchctl',f'''case "$1" in
 print) if [ "$(cat '{state}')" = running ]; then printf '  state = running\\n  pid = 22222\\n'; else echo 'Could not find service' >&2; exit 1; fi;;
 disable) [ "$(cat '{mode}')" != fail ];;
 bootout) [ "$(cat '{mode}')" != fail ] || exit 4; echo stopped >'{state}';;
 enable|bootstrap|kickstart) exit 0;; esac\n''')
 pf=f('pfctl',f'''M=$(cat '{mode}')
 if [ "$1" = -X ]; then [ "$M" = good ]; exit $?; fi
 if [ "$1" = -s ]; then
   case "$2" in References) case "$M" in stale) echo 'No pf_enabled references';; token-present) printf 'TOKENS:\\nPID Process Name TOKEN TIMESTAMP\\n23 pfctl 17171717 0 days\\n';; *) exit 5;; esac;; *) echo 'Status: Enabled';; esac
   exit 0; fi
 if [ "$1" = -sr ]; then echo 'anchor "com.apple/*" all'; exit 0; fi
 if [ "$1" = -a ]; then
   case "$3" in -F) [ "$4" = rules ] || exit 99; [ "$M" != fail ] || exit 5; : >'{rules}';;
   -sr) cat '{rules}';; esac; fi\n''')
 ps=f('ps',f'''if [ "$1" = -p ]; then cat '{stamp}'; exit 0; fi
 if [ "$(cat '{state}')" = running ]; then echo "33333 22222 $(cat '{engine_uid}') /Library/Application Support/ZapretPort/bin/zport-engine"; fi\n''')
 iface=f('ifconfig',"echo 'inet 10.77.0.1 --> 10.77.0.2 netmask 0xffffffff'\n")
 route=f('route',"echo 'interface: en0'\n")
 uid=f('id','echo 0\n')
 stat=f('stat',f'''case "$2" in '%u:%Lp') echo '0:600';; %z) wc -c <'{session}';; *) exit 1;; esac\n''')
 lock=f('lockf',f'''# No real system lock or privileged command. The only executable path allowed is the fixture shell command.
 if [ "$1" = -t ] && [ "$3" = 8 ]; then [ "$(cat '{mode}')" != busy ] || exit 75; exit 0; fi
 [ "$1" = -t ] && [ "$3" = 9 ]\n''')
 replacements={'/bin/launchctl':launch,'/sbin/pfctl':pf,'/bin/ps':ps,'/sbin/ifconfig':iface,'/sbin/route':route,'/usr/bin/id':uid,'/usr/bin/stat':stat,'/usr/bin/lockf':lock,'/var/run/zapret-port.pf-token':token,'/var/run/zapret-port.owner':owner,'/var/run/zapret-port.operation.lock':operation,'/var/run/zapret-port.test-session':session,'/var/run/zapret-port.lock':d/'lock','/Library/LaunchDaemons/local.yokich.zapretport.plist':plist,"ZPORT_BASE='/Library/Application Support/ZapretPort'":f"ZPORT_BASE='{fake}'",'sleep 0.1':':','kill "$child"':'mock_kill "$child"','[ "$I" -lt 120 ]':'[ "$I" -lt 3 ]','[ "$I" -lt 60 ]':'[ "$I" -lt 3 ]'}
 for name in ['lifecycle.sh','health.sh','stop.sh','restart.sh']:
  t=(source/name).read_text()
  for old,new in replacements.items(): t=t.replace(old,str(new))
  sanitized=t
  for v in (launch,pf,ps,iface,route,uid,stat,lock,token,owner,d/'lock',operation,session,plist): sanitized=sanitized.replace(str(v),'MOCK')
  for unsafe in ('/sbin/pfctl','/bin/launchctl','/sbin/ifconfig','/sbin/route','/var/run/zapret-port.','/Library/LaunchDaemons/local.yokich.zapretport.plist'):
   assert unsafe not in sanitized, (name, unsafe)
  if name=='stop.sh': t=t.replace('set -u','set -u\nmock_kill() { :; }',1) if 'set -u' in t else t
  (d/name).write_text(t)
 def run(name): return subprocess.run(['/bin/sh',str(d/name)],capture_output=True,text=True,timeout=10,env={**os.environ,'ZPORT_OPERATION_HELD':'1'})
 def helper(command): return subprocess.run(['/bin/sh','-c',f'. "{d}/lifecycle.sh"; '+command],capture_output=True,text=True,timeout=5)
 r=run('health.sh'); assert (r.returncode,r.stdout.strip())==(0,'33333'),r; print('healthy dropped process + all 10 PF rules PASS')
 for invalid in (canonical.splitlines()[0]+'\n'+canonical.splitlines()[-1]+'\n', canonical.replace('= 2053','= 443'), canonical.replace('on en0','on en1'),canonical.replace('to ! <','to <')):
  rules.write_text(invalid); assert run('health.sh').returncode!=0
 rules.write_text(canonical); print('partial, duplicate, wrong-interface and non-negated PF rules rejected PASS')
 assert helper('engine_ready 33333 22222').returncode==0
 assert helper('engine_ready 33334 22222').returncode!=0 and helper('engine_ready 33333 22223').returncode!=0
 for invalid_uid in ('0','501'):
  engine_uid.write_text(invalid_uid); assert run('health.sh').returncode!=0 and helper('engine_ready 33333 22222').returncode!=0
 engine_uid.write_text('2147483647'); print('exact engine/PID/parent and dropped UID ownership PASS')
 owner.write_text('22223\n'); assert run('health.sh').returncode!=0; owner.write_text('22222\n'); print('stale generation health rejected PASS')
 session.write_text('22222\n0 Thu Dec 24 22:00:00 2026\n501\n0\ngeneral-alt\n')
 assert helper('read_test_session').returncode==0 and helper('clear_stale_test_session').returncode==0 and session.exists()
 stamp.write_text('0 Thu Dec 24 22:01:00 2026'); assert helper('read_test_session').returncode==3 and helper('clear_stale_test_session').returncode==0 and not session.exists()
 print('test override live/stale identity and cleanup PASS')
 mode.write_text('busy'); r=subprocess.run(['/bin/sh',str(d/'stop.sh')],capture_output=True,text=True,timeout=5,env={k:v for k,v in os.environ.items() if k!='ZPORT_OPERATION_HELD'}); assert r.returncode==75 and state.read_text()=='running'; print('concurrent operation rejected before service changes PASS')
 mode.write_text('fail'); r=run('stop.sh'); assert r.returncode!=0 and token.exists(),r
 mode.write_text('token-present'); assert helper('release_own_token').returncode!=0 and token.exists()
 mode.write_text('stale'); assert helper('release_own_token').returncode==0 and not token.exists(); print('failed token release retained, confirmed stale token removed PASS')
 mode.write_text('good'); token.write_text('17171717\n'); r=run('stop.sh'); assert r.returncode==0 and not token.exists() and not owner.exists() and state.read_text().strip()=='stopped',r; print('clean stop PASS')
 state.write_text('running'); rules.write_text(canonical); owner.write_text('22222\n'); token.write_text('17171717\n'); r=run('restart.sh'); assert r.returncode!=0 and state.read_text().strip()=='stopped',r; print('unchanged engine on restart fails and stops PASS')
 s=(source/'test-strategies.sh').read_text(); fn=s[s.index('curl_test() {'):s.index('\nping_test()')]
 for status,expected in [('451','FAIL'),('403','FAIL'),('404','FAIL'),('200','OK'),('302','OK')]:
  out=d/'result'; shell=f"run_user() {{ printf '%s\\t0.100' {status}; }}\n"+fn+f'\ncurl_test tls12 example.invalid 203.0.113.1 {out}'
  subprocess.run(['/bin/sh','-c',shell],check=True,capture_output=True,timeout=3); assert out.read_text().startswith(expected),out.read_text()
 assert 'PING_OK=$((PING_OK + 1))' in s and 'SCORE=$((SCORE + 1)); PING_OK' not in s
 assert 'user_write selected-strategy' not in s and 'user_write ipset-mode' not in s and 'write_test_state "$STRATEGY"' in s
 assert 'curl -q --noproxy' in s and 'LINE=$(/usr/bin/head -1 "$DIR/ranked")' in s
 print('HTTP statuses 5/5, ICMP diagnostic only, user settings not overwritten, curl config ignored, baseline blocked targets retained PASS')
