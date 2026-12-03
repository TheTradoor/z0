"""Regenerate the [[test]] list of Cargo.toml from ../tests (run after adding a test file)."""
import os
import re

here = os.path.dirname(os.path.abspath(__file__))
tests = sorted(f[:-3] for f in os.listdir(os.path.join(here, "..", "tests")) if f.endswith(".rs"))
path = os.path.join(here, "Cargo.toml")
s = open(path).read()
s = re.sub(r"\n\[\[test\]\]\nname = \"[^\"]*\"\npath = \"[^\"]*\"\n", "\n", s)
block = "".join(f'\n[[test]]\nname = "{t}"\npath = "../tests/{t}.rs"\n' for t in tests)
marker = "# end of tests\n"
if marker not in s:
    s = s.replace("\n[patch.", "\n" + marker + "\n[patch.", 1)
s = s.replace(marker, block.lstrip("\n") + marker, 1)
s = re.sub(r"\n{3,}", "\n\n", s)
open(path, "w").write(s)
print(" ".join(tests))
