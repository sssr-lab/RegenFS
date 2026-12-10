"""Recovery descriptor transport uses bounded files and the standalone CLI ABI."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PAYLOAD = b"\x00opaque\xffrecovery\x00"


class RecoveryCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        build = Path(cls.build.name)
        source = build / "agentfs-policy.c"
        shutil.copyfile(ROOT / "agentfs/tools/agentfs-policy.c", source)
        cls.binary = build / "agentfs-policy"
        cls.simulated = build / "agentfs-policy-simulated"
        flags = ["gcc", "-Wall", "-Wextra", "-Werror", "-O2"]
        subprocess.run([*flags, str(source), "-o", str(cls.binary)], check=True)
        shim = build / "ioctl.c"
        shim.write_text(r'''
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "overlayfs.h"
int ioctl(int fd, unsigned long command, ...) {
    static const unsigned char bytes[] = "\0opaque\xffrecovery\0";
    const char *mode = getenv("RECOVERY_TEST_MODE");
    va_list ap;
    void *arg;
    (void)fd;
    va_start(ap, command); arg = va_arg(ap, void *); va_end(ap);
    if (command == OVL_IOC_CAPS) {
        struct ovl_ioc_caps *caps = arg;
        caps->capabilities = OVL_AGENTFS_CAP_RECOVERY_DESCRIPTOR;
        return 0;
    }
    if (command == OVL_IOC_POLICY_RECOVER) {
        /* "busy" stays busy, "busy:N" is busy for the first N calls. */
        struct ovl_ioc_policy_recover *recover = arg;
        const char *log = getenv("RECOVERY_TEST_LOG");
        static int calls;
        FILE *stream = log ? fopen(log, "a") : NULL;
        if (stream) { fputs("recover\n", stream); fclose(stream); }
        calls++;
        if (mode && (!strcmp(mode, "busy") ||
                     (!strncmp(mode, "busy:", 5) && calls <= atoi(mode + 5)))) {
            errno = EBUSY; return -1;
        }
        if (mode && !strcmp(mode, "stale")) { errno = ESTALE; return -1; }
        recover->policy_epoch = recover->prior_policy_epoch + 1;
        recover->nr_rules = 0;
        return 0;
    }
    struct ovl_ioc_recovery_descriptor *descriptor = arg;
    if (descriptor->hdr.version != 2 || descriptor->hdr.size != sizeof(*descriptor) ||
        descriptor->hdr.session_id != UINT64_MAX ||
        descriptor->hdr.observation_epoch != UINT64_MAX - 1 || descriptor->flags) {
        errno = EINVAL; return -1;
    }
    if (command == OVL_IOC_RECOVERY_EXPORT) {
        if (!descriptor->data_size) {
            descriptor->data_size = mode && !strcmp(mode, "oversized") ?
                OVL_AGENTFS_RECOVERY_DESCRIPTOR_MAX_BYTES + 1 : sizeof(bytes) - 1;
            return 0;
        }
        if (mode && !strcmp(mode, "grow")) {
            descriptor->data_size++; return 0;
        }
        memcpy((void *)(uintptr_t)descriptor->data_ptr, bytes, sizeof(bytes) - 1);
        descriptor->data_size = sizeof(bytes) - 1;
    } else if (command == OVL_IOC_RECOVERY_IMPORT) {
        if (descriptor->data_size != sizeof(bytes) - 1 ||
            memcmp((void *)(uintptr_t)descriptor->data_ptr, bytes, sizeof(bytes) - 1)) {
            errno = EBADMSG; return -1;
        }
    } else { errno = ENOTTY; return -1; }
    descriptor->mutation_seq = UINT64_MAX - 2;
    descriptor->health_seq = UINT64_MAX - 3;
    descriptor->status = 7;
    return 0;
}
''')
        shutil.copyfile(ROOT / "linux-6.12/include/uapi/linux/overlayfs.h", build / "overlayfs.h")
        subprocess.run([*flags, str(source), str(shim), "-o", str(cls.simulated)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.path = self.directory / "recovery-descriptor.bin"

    def invoke(self, command, *, simulated=False, extra=(), generation="0", mode=""):
        args = [str(self.simulated if simulated else self.binary), command,
                "--file", str(self.path), "--session", str(2**64 - 1),
                "--epoch", str(2**64 - 2), "--mount", str(self.directory)]
        if generation is not None:
            args += ["--generation", generation]
        return subprocess.run([*args, *extra], capture_output=True, text=True,
                              env={**os.environ, "RECOVERY_TEST_MODE": mode}, timeout=5)

    def test_standalone_commands_reach_nonoverlay_ioctl(self):
        self.path.write_bytes(PAYLOAD)
        for command in ("recovery-export", "recovery-import"):
            with self.subTest(command=command):
                result = self.invoke(command)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("evidence capabilities:", result.stderr)
                self.assertNotIn("Usage:", result.stderr)
        self.assertEqual(self.path.read_bytes(), PAYLOAD)

    def recover(self, mode):
        manifest = self.directory / "routes.json"
        manifest.write_text(json.dumps({"session_id": 5, "epoch": 4, "committed_routes": [],
                                        "unresolved_intents": []}))
        log = self.directory / "recover-calls.log"
        log.unlink(missing_ok=True)
        result = subprocess.run(
            [str(self.simulated), "recover", "--manifest", str(manifest), "--session", "9",
             "--mount", str(self.directory)], capture_output=True, text=True, timeout=30,
            env={**os.environ, "RECOVERY_TEST_MODE": mode, "RECOVERY_TEST_LOG": str(log)})
        return result, len(log.read_text().splitlines()) if log.exists() else 0

    def test_recover_retries_busy_for_a_bounded_time(self):
        # Recovery only tries to keep overlay operations out: EBUSY while one is in flight.
        result, calls = self.recover("busy:3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, 4)
        output = json.loads(result.stdout)
        self.assertEqual(output["policy_epoch"], 5)
        # The retry is recorded, not changed: three 10 ms waits before the fourth call.
        self.assertEqual(output["busy_retries"], 3)
        self.assertGreaterEqual(output["busy_wait_ns"], 3 * 10_000_000)
        self.assertLess(output["busy_wait_ns"], 5_000_000_000)
        result, calls = self.recover("")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, 1)
        self.assertEqual({key: json.loads(result.stdout)[key] for key in ("busy_retries", "busy_wait_ns")},
                         {"busy_retries": 0, "busy_wait_ns": 0})
        result, calls = self.recover("busy")
        self.assertEqual(result.returncode, 1)
        self.assertIn("policy recovery failed: Device or resource busy", result.stderr)
        self.assertEqual(calls, 501)
        waited = re.search(r"\(busy_retries=500 busy_wait_ns=(\d+)\)", result.stderr)
        self.assertIsNotNone(waited, result.stderr)
        self.assertGreaterEqual(int(waited[1]), 500 * 10_000_000)
        result, calls = self.recover("stale")
        self.assertEqual(result.returncode, 1)
        self.assertIn("policy recovery failed: Stale file handle (busy_retries=0 busy_wait_ns=0)",
                      result.stderr)
        self.assertEqual(calls, 1)

    def test_generation_is_required_and_unsigned(self):
        for generation in (None, "-1", str(2**64), "1.0", ""):
            with self.subTest(generation=generation):
                result = self.invoke("recovery-export", generation=generation)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_export_import_preserve_opaque_bytes_and_u64_json(self):
        for command in ("recovery-export", "recovery-import"):
            result = self.invoke(command, simulated=True, generation=str(2**64 - 1))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "generation": 2**64 - 1, "data_size": len(PAYLOAD),
                "session_id": 2**64 - 1, "observation_epoch": 2**64 - 2,
                "mutation_seq": 2**64 - 3, "health_seq": 2**64 - 4, "status": 7,
            })
        self.assertEqual(self.path.read_bytes(), PAYLOAD)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_export_replaces_symlink_without_writing_target(self):
        target = self.directory / "target"
        target.write_bytes(b"original")
        self.path.symlink_to(target)
        result = self.invoke("recovery-export", simulated=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.path.is_symlink())
        self.assertEqual(self.path.read_bytes(), PAYLOAD)
        self.assertEqual(target.read_bytes(), b"original")

    def test_unbounded_or_growing_export_preserves_previous_file(self):
        self.path.write_bytes(b"previous")
        for mode in ("oversized", "grow"):
            result = self.invoke("recovery-export", simulated=True, mode=mode)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(self.path.read_bytes(), b"previous")
            self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_import_rejects_invalid_files_before_ioctl(self):
        for kind in ("empty", "oversized", "directory", "symlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "empty":
                    self.path.touch()
                elif kind == "oversized":
                    with self.path.open("wb") as stream:
                        stream.truncate(4 * 1024 * 1024 + 1)
                elif kind == "directory":
                    self.path.mkdir()
                elif kind == "symlink":
                    self.path.symlink_to("missing")
                else:
                    os.mkfifo(self.path)
                result = self.invoke("recovery-import")
                if kind == "directory":
                    self.path.rmdir()
                else:
                    self.path.unlink()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("read recovery descriptor", result.stderr)
                self.assertNotIn("evidence capabilities:", result.stderr)


if __name__ == "__main__":
    unittest.main()
