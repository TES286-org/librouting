"""Wiring test for tests/vm/build_initramfs.sh — the guest's script set.

The initramfs packs a hand-listed set of interop scripts plus the
helpers they need. A lab that grows a new helper (the listener-port
picker was the first: every lab picked its port through
`_pick_port.sh` while the guest packed neither the picker nor a copy
of it, so four labs answered "No such file or directory" and the VM
leg went red) breaks only at runtime, inside the guest, far from the
list that forgot it. This test closes that gap statically: it reads
the copy list out of build_initramfs.sh, then walks every packed
script for the helpers it references — a `source`/`bash` of another
file under tests/interop/, or a call through a `_lib.sh` function
whose implementation lives in a sibling script — and fails when the
closure is not packed.

Run: python3 -m unittest discover -s tests/vm
"""

import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.path.join(REPO, "tests", "vm", "build_initramfs.sh")
INTEROP = os.path.join(REPO, "tests", "interop")

# Functions _lib.sh defines by shelling out to a sibling script; the
# sibling must be packed whenever a lab calls the function. Mapped by
# reading _lib.sh's own body: `lr_pick_port` runs _pick_port.sh.
HELPER_SCRIPTS = {
    "lr_pick_port": "_pick_port.sh",
}


def build_script_copies():
    """The interop files build_initramfs.sh packs into the guest."""
    text = open(BUILD, encoding="utf-8").read()
    copied = set()
    for match in re.finditer(
        r'cp "\$REPO/tests/interop/([^"]+)" ', text
    ):
        name = match.group(1)
        if "$" in name:
            continue  # the for-loop's variable, not a literal name
        copied.add(name)
    for match in re.finditer(r"for s in (.*?); do", text):
        for name in match.group(1).split():
            # Skip the shell's own tokens: the loop variable and the
            # line continuations that fold the list across lines.
            if name in ("\\",) or "$" in name:
                continue
            copied.add(name)
    return copied, text


class InitramfsScriptClosure(unittest.TestCase):
    def test_every_helper_the_packed_labs_reference_is_packed(self):
        copied, text = build_script_copies()
        self.assertTrue(copied, "no interop scripts found in the copy list")

        # The shared library is the one dependency every new-style lab
        # has; forgetting it fails every lab at once.
        self.assertIn(
            "_lib.sh",
            copied,
            "the shared library must be packed (labs source it)",
        )

        missing = {}
        for name in sorted(copied):
            path = os.path.join(INTEROP, name)
            self.assertTrue(
                os.path.isfile(path),
                f"the copy list names {name}, which does not exist",
            )
            body = open(path, encoding="utf-8", errors="replace").read()
            needed = set()
            # Direct references: source/x/bash another file under
            # tests/interop/.
            for ref in re.findall(r"""(?:source|\.)\s+
                    (?:"\$\{_?lr_lib_root\}"|"\$REPO"|tests/interop)/([A-Za-z0-9_.-]+)""",
                    body, re.X):
                needed.add(ref)
            for ref in re.findall(
                r"bash\s+(?:\"\$\{_?lr_lib_root\}\"|tests/interop)/([A-Za-z0-9_.-]+)",
                body,
            ):
                needed.add(ref)
            # Indirect references: a call through a _lib.sh function
            # whose implementation lives in a sibling script.
            for function, script in HELPER_SCRIPTS.items():
                if re.search(rf"\b{function}\b", body):
                    needed.add(script)
            # _lib.sh resolves its siblings relative to itself, so a
            # packed _lib.sh needs its own siblings packed.
            if name == "_lib.sh":
                for script in HELPER_SCRIPTS.values():
                    if script in body:
                        needed.add(script)
            gap = needed - copied
            if gap:
                missing[name] = sorted(gap)
        self.assertEqual(
            missing,
            {},
            "the guest cannot run these labs — pack the helpers they "
            "reference",
        )


if __name__ == "__main__":
    unittest.main()
