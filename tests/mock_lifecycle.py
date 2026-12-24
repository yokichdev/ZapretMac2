"""Mock-only lifecycle regression. Replaces all privileged binaries and state paths.
Never run as root. No network or launchd changes.
"""
import pathlib,subprocess,tempfile,os,sys
assert os.geteuid()!=0, 'Mock lifecycle test must run unprivileged'
source=pathlib.Path(sys.argv[1]).resolve()/'Contents/Resources/Payload' if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[1]/'macos/Payload'
with tempfile.TemporaryDirectory(prefix='zport-lifetest.') as q:
 d=pathlib.Path(q); b=d/'bin'; b.mkdir(); fake=d/'installed'; fake.mkdir(); (fake/'health.sh').touch(); (fake/'health.sh').chmod(0o755)
 state=d/'state'; state.write_text('running'); mode=d/'mode'; mode.write_text('good'); token=d/'token'; token.write_text('17171717\n'); owner=d/'owner'; owner.write_text('22222\n'); rules=d/'rules'; rules.write_text('active'); plist=d/'service.plist'; plist.touch(); engine_uid=d/'engine_uid'; engine_uid.write_text('2147483647')
 def f(name,body):
  p=b/name; p.write_text('#!/bin/sh\n'+body); p.chmod(0o755); return p
 launch=f('launchctl',f'''case "$1" in
 print) if [ "$(cat '{state}')" = running ]; then printf '  state = running\\n  pid = 22222\\n'; else echo 'Could not find service' >&2; exit 1; fi;;
 disable) [ "$(cat '{mode}')" != fail ];;
 bootout) [ "$(cat '{mode}')" != fail ] || exit 4; echo stopped >'{state}';;
 enable|bootstrap|kickstart) exit 0;; esac\n''')
 pf=f('pfctl',f'''if [ "$1" = -X ]; then [ "$(cat '{mode}')" != fail ]; exit $?; fi
 if [ "$1" = -s ]; then echo 'Status: Enabled'; exit 0; fi
 if [ "$1" = -sr ]; then echo 'anchor "com.apple/*" all'; exit 0; fi
 if [ "$1" = -a ]; then
   case "$3" in -F) [ "$4" = rules ] || exit 99; [ "$(cat '{mode}')" != fail ] || exit 5; echo stopped >'{rules}';;
   -sr) if [ "$(cat '{rules}')" = active ]; then echo 'pass out quick on en0 route-to (utun50 10.77.0.2) inet proto tcp from any to ! <zport_bypass4> no state'; echo 'pass out quick on en0 route-to (utun50 10.77.0.2) inet proto udp from any to ! <zport_bypass4> no state'; fi;; esac; fi\n''')
 ps=f('ps',f'''if [ "$(cat '{state}')" = running ]; then echo "33333 22222 $(cat '{engine_uid}') /Library/Application Support/ZapretPort/bin/zport-engine"; fi\n''')
 iface=f('ifconfig',"echo 'inet 10.77.0.1 --> 10.77.0.2 netmask 0xffffffff'\n")
 uid=f('id','echo 0\n')
 replacements={'/bin/launchctl':launch,'/sbin/pfctl':pf,'/bin/ps':ps,'/sbin/ifconfig':iface,'/usr/bin/id':uid,'/var/run/zapret-port.pf-token':token,'/var/run/zapret-port.owner':owner,'/var/run/zapret-port.lock':d/'lock','/Library/LaunchDaemons/local.yokich.zapretport.plist':plist,"ZPORT_BASE='/Library/Application Support/ZapretPort'":f"ZPORT_BASE='{fake}'",'sleep 0.1':':','[ "$I" -lt 120 ]':'[ "$I" -lt 3 ]','[ "$I" -lt 60 ]':'[ "$I" -lt 3 ]'}
 for name in ['lifecycle.sh','health.sh','stop.sh','restart.sh']:
  t=(source/name).read_text()
  for old,new in replacements.items(): t=t.replace(old,str(new))
  sanitized=t
  for v in (launch,pf,ps,iface,uid,token,owner,d/'lock',plist): sanitized=sanitized.replace(str(v),'MOCK')
  for unsafe in ('/sbin/pfctl','/bin/launchctl','/var/run/zapret-port.','/Library/LaunchDaemons/local.yokich.zapretport.plist'):
   assert unsafe not in sanitized, (name, unsafe)
  (d/name).write_text(t)
 def run(name): return subprocess.run(['/bin/sh',str(d/name)],capture_output=True,text=True,timeout=10)
 r=run('health.sh'); assert (r.returncode,r.stdout.strip())==(0,'33333'),r; print('healthy dropped process+PF mock PASS')
 for invalid_uid in ('0','501'):
  engine_uid.write_text(invalid_uid); r=run('health.sh'); assert r.returncode!=0,r
 engine_uid.write_text('2147483647'); print('root transient and arbitrary UID health rejected PASS')
 owner.write_text('22223\n'); r=run('health.sh'); assert r.returncode!=0,r; print('stale generation health reject PASS'); owner.write_text('22222\n')
 mode.write_text('fail'); r=run('stop.sh'); assert r.returncode!=0 and token.exists(),r; print('mock launchctl/PF failure: truthful rc, token retained PASS')
 mode.write_text('good'); r=run('stop.sh'); assert r.returncode==0 and not token.exists() and not owner.exists() and state.read_text().strip()=='stopped',r; print('mock stop clean PASS')
 state.write_text('running'); rules.write_text('active'); owner.write_text('22222\n'); token.write_text('17171717\n'); r=run('restart.sh'); assert r.returncode!=0 and state.read_text().strip()=='stopped',r; print('mock kickstart fails to reach new engine: restart returns error and stops PASS')
 # Exercise exact score helper on fixtures, no network.
 s=(source/'test-strategies.sh').read_text(); fn=s[s.index('curl_test() {'):s.index('\nping_test()')]
 for status,expected in [('451','FAIL'),('403','FAIL'),('404','FAIL'),('200','OK'),('302','OK')]:
  out=d/'result'; shell=f"run_user() {{ printf '%s\\t0.100' {status}; }}\n"+fn+f'\ncurl_test tls12 example.invalid 203.0.113.1 {out}'
  subprocess.run(['/bin/sh','-c',shell],check=True,capture_output=True,timeout=3); assert out.read_text().startswith(expected),out.read_text()
 print('HTTP statuses strict score 5/5 PASS')
 assert 'PING_OK=$((PING_OK + 1))' in s and 'SCORE=$((SCORE + 1)); PING_OK' not in s
 print('ICMP excluded from score PASS')
