"""Watches this computer while curl opens two web pages. Needs the rights of an administrator.

    python tests/live.py target/release/readable-later
"""
import json, os, subprocess, sys, time

program = os.path.abspath(sys.argv[1])
command = [program, "--seconds", "12", "--json"]
if hasattr(os, "geteuid") and os.geteuid():
    command.insert(0, "sudo")
watching = subprocess.Popen(command, stdout=subprocess.PIPE)
time.sleep(3)
for page in "https://github.com/", "http://example.com/":
    subprocess.run(["curl", "-s", "-o", os.devnull, page], check=True)
report = json.loads(watching.communicate()[0])
for m in report["mail"]:
    print(m["from"], m["to"], m["port"], m["class"], m["how"], m["bytes"], sep="\t")
sent = {(m["from"].removesuffix(".exe"), m["to"], m["class"]) for m in report["mail"]}
assert ("curl", "example.com", "open") in sent
assert sent & {("curl", "github.com", "later"), ("curl", "github.com", "sealed")}
