"""Parse bundled, trusted native templates without opening a network device."""
from pathlib import Path
import tempfile, subprocess, sys
p=Path(sys.argv[1]).resolve()/'Contents/Resources/Payload'
exe=p/'bin/zport-engine'
n=0
with tempfile.TemporaryDirectory(prefix='zport config ') as scratch:
    tmp=Path(scratch)/'verify.conf'
    for f in sorted((p/'strategies').glob('*.conf.in')):
        s=f.read_text().replace('@BASE@',str(p)).replace('@LISTS@',str(p/'default-lists')).replace('@IPSET@',str(p/'ipset-none.txt'))
        tmp.write_text('--dry-run\n'+s)
        r=subprocess.run([exe,'@'+str(tmp)],capture_output=True,timeout=10)
        output=r.stdout+r.stderr
        if r.returncode or b'command line parameters verified' not in output:
            raise SystemExit(f.name+': '+output.decode(errors='replace')[-600:])
        n+=1
assert n==21
print(f'{n}/{n} native configurations accepted by native engine in dry-run (no network)')
