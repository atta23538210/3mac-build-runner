import subprocess, sys
chunk = sys.argv[1]
mode = "validate"
r = subprocess.run([sys.executable, "-u", "attack_100m.py", mode, chunk, "4"])
sys.exit(r.returncode)
