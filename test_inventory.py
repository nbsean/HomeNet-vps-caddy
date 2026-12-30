# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the release packager without network access or a Go toolchain."""
import base64
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parent
MODULE = "example.org/Lib"
VERSION = "v1.0.0"
PREFIX = f"{MODULE}@{VERSION}/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "src"
        (self.src / "check").mkdir(parents=True)
        for name in ("LICENSE", "go.mod", "main.go", "check/main.go", "modules.txt",
                     "inventory.py", "build.sh", "fetch.sh"):
            shutil.copyfile(ROOT / name, self.src / name)
        self.spec = json.loads((ROOT / "sources.json").read_bytes())
        self.tools = self.spec["sha256"]
        for name in self.tools:
            self.tools[name] = sha(name.encode())
        (self.src / "sources.json").write_bytes(json.dumps(self.spec).encode())

        # Insert in reverse order to exercise the sorted h1 file list.
        self.files = {"sub/NOTICE.txt": b"notice", "lib.go": b"package lib", "LICENSE": b"terms"}
        rows = "".join(f"{sha(data)}  {PREFIX}{path}\n"
                       for path, data in sorted(self.files.items()))
        self.h1 = "h1:" + base64.b64encode(hashlib.sha256(rows.encode()).digest()).decode()
        self.record = f"{MODULE} {VERSION} {self.h1}\n".encode()
        (self.src / "go.sum").write_bytes(self.record)
        self.cache = self.root / "modules.tar"
        self.make_cache()

    def make_cache(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in self.files.items():
                z.writestr(PREFIX + name, data)
        with tarfile.open(self.cache, "w") as tar:
            member = tarfile.TarInfo(f"cache/download/example.org/!lib/@v/{VERSION}.zip")
            member.size = buf.tell()
            buf.seek(0)
            tar.addfile(member, buf)

    def build_output(self, index=0):
        out = self.root / f"out{index}"
        out.mkdir()
        (out / "Go-LICENSE").write_bytes(b"Go terms")
        for name in self.tools:
            (out / name).write_bytes(name.encode())
            (out / name).chmod(0o600 if index else 0o755)
            (out / (name + ".modules")).write_bytes(b"=> " + self.record)
        return out

    def package(self, out, error=None):
        dest = self.root / (out.name + "-delivery")
        proc = subprocess.run([sys.executable, "-B", "inventory.py", self.cache, out, dest],
                              cwd=self.src, capture_output=True, text=True)
        if error:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(error, proc.stderr)
            self.assertFalse(dest.exists())
            return
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return dest

    def test_reproducible_delivery(self):
        results = []
        for index in range(2):
            dest = self.package(self.build_output(index))
            manifest = (dest / "SHA256SUMS").read_bytes()
            archive = dest / f"vps-caddy-{self.spec['version']}.tar"
            results.append((manifest, archive.read_bytes()))
            with tarfile.open(archive) as tar:
                def read(path):
                    return tar.extractfile(path).read()

                self.assertEqual(read("SHA256SUMS"), manifest)
                names = []
                for line in manifest.decode().splitlines():
                    digest, name = line.split("  ", 1)
                    names.append(name)
                    self.assertEqual(sha(read(name)), digest)
                    self.assertEqual(tar.getmember(name).mode, 0o755 if name in self.tools else 0o644)
                self.assertEqual(names, sorted(set(names)))
                self.assertEqual(tar.getnames(), ["SHA256SUMS", *names])
                self.assertTrue(self.tools.keys() <= set(names))
                self.assertEqual(read("licenses/HomeNet-LICENSE"), (ROOT / "LICENSE").read_bytes())
                self.assertEqual(read("Go-LICENSE"), b"Go terms")
                notices = [read(n) for n in names if n.startswith("licenses/example.org_Lib/")]
                self.assertCountEqual(notices, [b"notice", b"terms"])
                sbom = json.loads(read("sbom.cdx.json"))
                self.assertEqual(sbom["bomFormat"], "CycloneDX")
                self.assertEqual(sbom["components"], [{
                    "type": "library", "name": MODULE, "version": VERSION,
                    "purl": f"pkg:golang/{MODULE}@{VERSION}",
                    "properties": [{"name": "go:checksum", "value": self.h1}],
                }])
        self.assertEqual(*results)

    def test_modified_executable(self):
        out = self.build_output()
        (out / "caddy-linux-arm64").write_bytes(b"changed")
        self.package(out, "unexpected executable digest")

    def test_modified_module(self):
        self.files["lib.go"] += b"\n// changed"
        self.make_cache()
        self.package(self.build_output(), "module archive checksum mismatch")

    def test_unlocked_dependency(self):
        (self.src / "go.sum").write_bytes(b"")
        self.package(self.build_output(), "linked module outside go.sum")

    def test_unexpected_file(self):
        out = self.build_output()
        (out / "extra").touch()
        self.package(out, "use a clean build directory")


if __name__ == "__main__":
    unittest.main()
