"""Integration tests. No admin, GUI, external networking, root helpers, or service startups."""
import json, os, pathlib, subprocess, sys, tempfile, hashlib
app=pathlib.Path(sys.argv[1]).resolve(); cli=app/'Contents/MacOS/ZapretPort'
data=app/'Contents/Resources/Payload'; checks=0
def run(*a,code=0):
    global checks
    p=subprocess.run([cli,*map(str,a)],capture_output=True,timeout=20,text=True)
    assert p.returncode==code,(a, p.returncode, p.stdout,p.stderr)
    checks+=1
    return p.stdout
run('--help'); run('--limits'); run('--doctor'); run('--unrecognized',code=2)
snapshot=json.loads((data/'windows-audit.json').read_text())
assert len(snapshot)==24 and sum(x.get('nativePreset') is not None for x in snapshot)==21
assert all(x['engine']=='winws2' and x['includesLua'] and not x['executableOnMac'] for x in snapshot)
assert "Mac: 21 | Windows: 24" in run('--catalog')
for f in (data/'default-lists').glob('*.txt'): run('--check-list',f.name,f)
with tempfile.TemporaryDirectory() as temp:
    d=pathlib.Path(temp); f=d/'check.txt'
    def check(value, kind, expected_code):
        f.write_bytes(value)
        return run('--check-list',kind,f,code=expected_code)
    assert 'OK: 2' in check(b'# comment\r\nExample.Org\r\nexample.ORG\r\n^sub.test\n', 'list-general.txt',0)
    assert 'OK: 2' in check(b'10.10.1.1/24\n2001:db8::/32\n','ipset-all.txt',0)
    for bad in [b'--flag',b'.',b'^',b'bad..net',b'foo-.bar',b'http://foo',b'foo\x00bar',b'\xff',b'a'*64+b'.net']:
        check(bad,'list-general.txt',2)
    for bad in [b'::1/129',b'0.0.0.0/33',b'::::',b'127.0.0.1/2/3',b'127.0.0.1/',b'127.0.0.1/+2',b'/',b'2001:db8::1%en0']:
        check(bad,'ipset-all.txt',2)
    check(b'127.0.0.1','../unsafe',2)
    sy=d/'linked'; sy.symlink_to(f); run('--check-list','list-general.txt',sy,code=2)
    run('--audit-windows',d,code=2)
    sentinel=d/'must-not-appear'
    bat=d/'general (ALT999).bat'; bat.write_bytes(b'@echo off\r\nwinws2.exe --lua-init=x & touch '+str(sentinel).encode())
    rows=json.loads(run('--audit-windows',d))
    assert len(rows)==1 and rows[0]['engine']=='winws2' and rows[0]['executableOnMac']==False and 'nativePreset' not in rows[0] and rows[0]['sha256']==hashlib.sha256(bat.read_bytes()).hexdigest() and not sentinel.exists()
    # invalid UTF-8 is not accepted as a runnable/silently translated script
    bat.write_bytes(b'\xff\xfe\xff');run('--audit-windows',d,code=2)
if len(sys.argv)>2:
    rows=json.loads(run('--audit-windows',sys.argv[2]))
    assert sorted(rows,key=lambda x:x['name'])==sorted(snapshot,key=lambda x:x['name'])
print(str(checks)+' successful CLI checks; profile and checksum assertions passed.')
