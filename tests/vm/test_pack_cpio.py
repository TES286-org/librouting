"""Unit tests for tests/vm/pack_cpio.py — the initramfs packer.

The packer emits newc hardlink groups for identical regular files (the
guest userland of a single-binary-coreutils distro would otherwise pack
into hundreds of duplicated megabytes). These tests pin the archive
shape — one data entry per content group, zero-size duplicates sharing
the group's inode, the group's size in nlink — and replay the kernel's
initramfs extraction (init/initramfs.c `maybe_link()` + `do_name()`) to
check the tree the guest actually receives.

Run: python3 -m unittest discover -s tests/vm
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACK = os.path.join(REPO, "tests", "vm", "pack_cpio.py")

MAGIC = b"070701"
TRAILER = "TRAILER!!!"

HEADER_FIELDS = [
    "ino", "mode", "uid", "gid", "nlink", "mtime", "filesize",
    "devmajor", "devminor", "rdevmajor", "rdevminor", "namesize", "chksum",
]


def parse_newc(blob):
    """Yield (name, fields, data) for each newc entry, like the kernel."""
    off = 0
    while off + 110 <= len(blob):
        assert blob[off:off + 6] == MAGIC, f"bad magic at {off}"
        vals = {}
        for i, f in enumerate(HEADER_FIELDS):
            start = off + 6 + i * 8
            vals[f] = int(blob[start:start + 8], 16)
        name_end = off + 110 + vals["namesize"]
        name = blob[off + 110:name_end - 1].decode()
        data_start = (name_end + 3) & ~3
        data_end = data_start + vals["filesize"]
        yield name, vals, blob[data_start:data_end]
        off = (data_end + 3) & ~3
        if name == TRAILER:
            return


def extract_like_kernel(blob, dst):
    """Replay the extractor: create the first file of a hardlink group,
    link the duplicates (body length 0) to it."""
    links = {}  # (devmajor, devminor, ino) -> first name
    for name, vals, data in parse_newc(blob):
        if name == TRAILER:
            break
        path = os.path.join(dst, name)
        ftype = vals["mode"] & 0o170000
        if ftype == 0o040000:
            os.makedirs(path, exist_ok=True)
        elif ftype == 0o120000:
            os.symlink(data.decode(), path)
        elif ftype == 0o100000:
            key = (vals["devmajor"], vals["devminor"], vals["ino"])
            if vals["nlink"] >= 2:
                if key in links:
                    os.link(os.path.join(dst, links[key]), path)
                    # The extractor opens the linked name without
                    # O_TRUNC and writes body_len bytes; a duplicate
                    # carrying data would corrupt the shared inode.
                    assert vals["filesize"] == 0, (
                        f"{name}: duplicate carries data")
                    continue
                links[key] = name
            with open(path, "wb") as fh:
                fh.write(data)
        else:
            raise AssertionError(f"unexpected ftype {oct(ftype)}")


class PackCpioTests(unittest.TestCase):
    def setUp(self):
        self.src = tempfile.mkdtemp(prefix="lr-vm-pack-src.")
        self.out = tempfile.mkdtemp(prefix="lr-vm-pack-out.")
        self.dst = tempfile.mkdtemp(prefix="lr-vm-pack-x.")

    def tearDown(self):
        for d in (self.src, self.out, self.dst):
            shutil.rmtree(d, ignore_errors=True)

    def pack(self):
        cpio = os.path.join(self.out, "test.cpio")
        subprocess.run([sys.executable, PACK, self.src, cpio],
                       check=True, capture_output=True)
        with open(cpio, "rb") as fh:
            return fh.read()

    def test_identical_files_pack_as_one_hardlink_group(self):
        # A single-binary-coreutils-shaped tree: many names, one
        # payload (Ubuntu's multi-call binary is ~11 MiB; 1 MiB here
        # keeps the test fast while proving the same property).
        payload = os.urandom(1024 * 1024)
        for name in ("cat", "ls", "cp", "mv", "dd", "sort"):
            with open(os.path.join(self.src, name), "wb") as fh:
                fh.write(payload)
        os.makedirs(os.path.join(self.src, "sub"))
        with open(os.path.join(self.src, "unique.txt"), "wb") as fh:
            fh.write(b"unique payload\n")
        os.symlink("unique.txt", os.path.join(self.src, "sub", "link"))
        # A duplicate in a subdirectory still joins the group.
        with open(os.path.join(self.src, "sub", "dup"), "wb") as fh:
            fh.write(payload)

        blob = self.pack()

        # Six copies of 1 MiB plus one duplicate cost one payload,
        # not seven: the archive must stay under ~2 MiB.
        self.assertLess(len(blob), 2 * 1024 * 1024,
                        f"dedup failed: archive is {len(blob)} bytes")

        by_name = {n: (v, d) for n, v, d in parse_newc(blob)}
        for n in ("./cat", "./ls", "./sub/dup", "./unique.txt", "./sub/link"):
            self.assertIn(n, by_name, f"missing entry {n}")

        v_cat, d_cat = by_name["./cat"]
        v_dup, d_dup = by_name["./sub/dup"]
        self.assertEqual(len(d_cat), len(payload),
                         "the group's first entry carries the data")
        self.assertEqual(len(d_dup), 0, "the duplicate must be zero-size")
        self.assertEqual(v_cat["ino"], v_dup["ino"],
                         "the group shares one inode")
        self.assertEqual(v_cat["devmajor"], v_dup["devmajor"])
        self.assertEqual(v_cat["devminor"], v_dup["devminor"])
        self.assertEqual(v_cat["mtime"], v_dup["mtime"],
                         "the group shares one mtime (link hash key)")
        self.assertEqual(v_cat["nlink"], 7,
                         "nlink counts the whole group")
        v_uni, d_uni = by_name["./unique.txt"]
        self.assertEqual((v_uni["nlink"], len(d_uni)), (1, 15))

        extract_like_kernel(blob, self.dst)
        # Contents and hardlink identity in the extracted tree.
        self.assertEqual(open(os.path.join(self.dst, "cat"), "rb").read(),
                         payload)
        self.assertEqual(
            open(os.path.join(self.dst, "sub", "dup"), "rb").read(), payload)
        cat_ino = os.stat(os.path.join(self.dst, "cat")).st_ino
        self.assertEqual(cat_ino,
                         os.stat(os.path.join(self.dst, "ls")).st_ino)
        self.assertEqual(cat_ino,
                         os.stat(os.path.join(self.dst, "sub", "dup")).st_ino,
                         "the duplicate must hardlink to the group's file")
        self.assertEqual(os.stat(os.path.join(self.dst, "unique.txt")).st_nlink, 1)
        self.assertEqual(os.readlink(os.path.join(self.dst, "sub", "link")),
                         "unique.txt")

    def test_unique_tree_round_trips(self):
        os.makedirs(os.path.join(self.src, "a", "b"))
        with open(os.path.join(self.src, "a", "b", "f"), "wb") as fh:
            fh.write(b"payload")
        os.symlink("../f", os.path.join(self.src, "a", "b", "s"))

        blob = self.pack()
        extract_like_kernel(blob, self.dst)
        self.assertEqual(
            open(os.path.join(self.dst, "a", "b", "f"), "rb").read(),
            b"payload")
        self.assertEqual(os.readlink(os.path.join(self.dst, "a", "b", "s")),
                         "../f")

    def test_empty_files_join_their_own_group(self):
        for name in ("e1", "e2", "e3"):
            with open(os.path.join(self.src, name), "wb"):
                pass
        blob = self.pack()
        by_name = {n: v for n, v, _d in parse_newc(blob)}
        v1, v2, v3 = (by_name[f"./e{i}"] for i in (1, 2, 3))
        self.assertEqual(v1["ino"], v2["ino"])
        self.assertEqual(v3["nlink"], 3)
        self.assertEqual(v1["filesize"], 0)


if __name__ == "__main__":
    unittest.main()
