import subprocess, sys, os, time
chunk=int(sys.argv[1]); nchunks=4
files=sorted(f for f in os.listdir("gate-tests") if f.startswith("test_") and f.endswith(".py"))
mine=[f for i,f in enumerate(files) if i%nchunks==chunk]
out=open(f"gate-chunk{chunk}.log","w")
for f in mine:
    t0=time.time()
    try:
        r=subprocess.run([sys.executable,"-m","unittest",f[:-3]],cwd="gate-tests",capture_output=True,text=True,timeout=1200)
        tail=(r.stderr or r.stdout).strip().splitlines()
        out.write(f"FILE {f} exit={r.returncode} {time.time()-t0:.1f}s :: {' | '.join(tail[-3:])}\n")
        if r.returncode:
            out.write(r.stderr[-6000:]+"\n---\n")
    except subprocess.TimeoutExpired:
        out.write(f"FILE {f} TIMEOUT1200\n")
    out.flush()
out.write("CHUNK-DONE\n"); out.close()
print(open(f"gate-chunk{chunk}.log").read())
import re
bad=len(re.findall(r"exit=[1-9]|TIMEOUT", open(f"gate-chunk{chunk}.log").read()))
print(f"CHUNK {chunk} BADFILES={bad}")
sys.exit(1 if bad else 0)
