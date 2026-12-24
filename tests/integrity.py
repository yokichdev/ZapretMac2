"""Integrity regressions and malformed list inputs. Operates on a temporary application copy."""
from pathlib import Path
import tempfile
import subprocess
import random
import sys
app=Path(sys.argv[1]).resolve()

with tempfile.TemporaryDirectory() as d:
    clone=Path(d)/'ZapretPort.app'
    subprocess.run(['/usr/bin/ditto',str(app),str(clone)],check=True)
    cli=clone/'Contents/MacOS/ZapretPort'
    p=clone/'Contents/Resources/Payload/windows-audit.json'
    original=p.read_bytes()
    for modified in (original+b' ', b'X'+original[1:]):
        p.write_bytes(modified)
        result=subprocess.run([cli,'--doctor'],capture_output=True,timeout=10)
        assert result.returncode==2, (result.returncode,result.stdout,result.stderr)
    p.write_bytes(original)
    extra=p.parent/'unexpected.txt'
    extra.write_text('fixture')
    result=subprocess.run([cli,'--doctor'],capture_output=True,timeout=10)
    assert result.returncode==2
    extra.unlink()
    extra.symlink_to(p)
    result=subprocess.run([cli,'--doctor'],capture_output=True,timeout=10)
    assert result.returncode==2
    extra.unlink()
    result=subprocess.run([cli,'--doctor'],capture_output=True,timeout=10)
    assert result.returncode==0
    print('Integrity doctor rejects wrong size, same-size tampering, unexpected files and links; restored copy passes')
    cli=app/'Contents/MacOS/ZapretPort'
    f=Path(d)/'check.txt'; rng=random.Random(741)
    for i in range(120):
        if i%2:
            value=bytes(rng.choice(b'abc0123./:^-_\n\r') for x in range(rng.randrange(0,200)))
        else:
            value=bytes(rng.randrange(256) for x in range(rng.randrange(0,200)))
        f.write_bytes(value)
        for k in ('ipset-exclude-user.txt','list-general-user.txt'):
            result=subprocess.run([cli,'--check-list',k,f],capture_output=True,timeout=5)
            assert result.returncode in (0,2), (result.returncode,result.stdout,result.stderr)
    print('240 random CLI list inputs exited normally; no crashes')
