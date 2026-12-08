"""Merge one benchmark JSON line with /usr/bin/time output and the current load average."""
import json
import sys

run = json.load(open(sys.argv[1]))
run.update(json.load(open(sys.argv[2])))
run["run"] = int(sys.argv[3])
run["loadavg_1m"] = float(open("/proc/loadavg").read().split()[0])
print(json.dumps(run))
