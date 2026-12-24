"""Nonprivileged tests of the exact PF anchor renderer used at runtime (never load rules)."""
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

payload = Path(sys.argv[1]).resolve() / 'Contents/Resources/Payload' if len(sys.argv)>1 else Path('macos/Payload').resolve()
dc = payload/'proxy-dc.sh'
pf = payload/'pf-rules.sh'
checks = 0

def run(cmd, *, text='', ok=True):
    global checks
    result = subprocess.run(cmd, input=text, capture_output=True, timeout=10, text=True)
    assert (result.returncode == 0) == ok, (cmd, result.returncode, result.stderr)
    checks += 1
    return result.stdout

with tempfile.TemporaryDirectory() as d:
    config = Path(d)/'config.json'
    guess = 'SENSITIVE_TEST_DO_NOT_PRINT'
    def read(obj, ok=True):
        config.write_text(json.dumps(obj))
        s = run(['/bin/sh', str(dc), str(config)], ok=ok)
        assert guess not in s
        return s
    assert run(['/bin/sh',str(dc),str(config)]) == ''
    assert read({'secret': guess}) == ''
    assert read({'secret': guess,'dc_ip': []}) == ''
    real = read({'secret':guess, 'dc_ip':['2:149.154.167.220','4:149.154.167.220','3:203.0.113.29']})
    assert real == '149.154.167.220\n149.154.167.220\n203.0.113.29\n'
    for bad in ['bad', {'x':'2:1.2.3.4'}, [7], ['2:259.1.1.1'], ['2:1.2.3.004'], ['2:1.2.3.4\npass in all'], ['2:1.2.3.4/0'], ['2:evil.example'], ['2:1.2.3.4']*33]:
        assert read({'secret':guess,'dc_ip':bad}, ok=False) == ''
    config.write_text('[]')
    run(['/bin/sh', str(dc), str(config)],ok=False)
    config.write_text('{not JSON')
    run(['/bin/sh', str(dc), str(config)],ok=False)
    config.unlink(); config.symlink_to('/dev/null')
    run(['/bin/sh', str(dc), str(config)],ok=False)

render = lambda data='', iface='en0', ok=True: run(['/bin/sh',str(pf),iface],text=data,ok=ok)
no_custom = render()
rules = render(real)
for invalid in ['0.0.0.0/0','1.2.3.004','1.2.3.4\npass in all','1.2.3.999','1..2.3','1.2.3.4 ']:
    assert render(invalid,ok=False) == ''
for iface in ['utun1','lo0','en0\nrule','en0;do','']:
    assert render(iface=iface,ok=False) == ''

pattern = r'^table <zport_bypass4> const \{ (.*) \}$'
def nets(rule):
    a = re.match(pattern,rule.splitlines()[0])
    assert a
    return [ipaddress.ip_network(x,strict=True) for x in a.group(1).split(', ')]
fixed = nets(no_custom); all_nets = nets(rules)
assert len(fixed) == 18 and len(set(all_nets))==20
for ip in ('127.0.0.1','192.168.10.15','149.154.167.220','149.154.175.205','91.108.56.1','185.76.151.254','203.0.113.29'):
    assert any(ipaddress.ip_address(ip) in n for n in all_nets), ip
for ip in ('1.1.1.1','8.8.8.8','142.250.185.46','203.0.113.30'):
    assert not any(ipaddress.ip_address(ip) in n for n in all_nets), ip
for line in rules.splitlines()[1:]:
    assert 'pass out quick on en0 route-to' in line and 'to ! <zport_bypass4>' in line and 'inet proto' in line and 'no state' in line
# Test Apple's actual PF parser on the same rules as install/run uses, without loading.
for r in (no_custom, rules):
    run(['/sbin/pfctl','-n','-a','com.apple/zapret-port','-f','-'],text=r)
assert '--' not in rules
print(f'{checks} successful TG coexistence checks; PF syntax and route predicates verified offline.')
