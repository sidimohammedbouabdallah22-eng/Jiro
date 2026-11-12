"""Bounded failure detection and shutdown for a project-owned VirtualBox guest."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time


class GuestKernelPanic(RuntimeError):
    pass


class SerialWatch:
    def __init__(self, path):
        self.path, self.offset, self.tail = Path(path), 0, b''
        self.failure = None

    def check(self):
        if self.failure:
            raise GuestKernelPanic(self.failure)
        if not self.path.exists():
            return
        size = self.path.stat().st_size
        if size < self.offset:
            self.offset, self.tail = 0, b''
        with self.path.open('rb') as stream:
            stream.seek(self.offset)
            for _ in range(16):
                block = stream.read(64 << 10)
                if not block:
                    break
                self.offset += len(block)
                data = self.tail + block
                if b'Kernel panic - not syncing:' in data:
                    self.failure = 'guest kernel panic detected in owned serial log'
                    raise GuestKernelPanic(self.failure)
                self.tail = data[-512:]


def watched_run(argv, watch, timeout):
    """Stop only the child we started when its guest panics or its deadline expires."""
    watch.check()
    process = subprocess.Popen([str(value) for value in argv], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + timeout
    try:
        while True:
            watch.check()
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                stdout, stderr = process.communicate(timeout=min(.25, left))
            except subprocess.TimeoutExpired:
                continue
            watch.check()
            return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
    except BaseException as error:
        if process.poll() is None:
            process.kill()
        stdout, stderr = process.communicate(timeout=10)
        error.output, error.stderr = stdout, stderr
        raise


def parse_info(text):
    values = {}
    for line in text.splitlines():
        if '=' not in line:
            continue
        name, value = line.split('=', 1)
        # VBox quotes strings but UART paths can contain raw Windows escapes;
        # machine-readable output is not uniformly JSON string syntax.
        values[name] = value[1:-1].replace('\\"', '"').replace('\\\\', '\\') if value.startswith('"') and value.endswith('"') else value
    return values


def acquire_lease(path):
    lease = path.open('a+b')
    try:
        if os.name == 'nt':
            import msvcrt
            lease.seek(0, 2)
            if lease.tell() == 0:
                lease.write(b'\0'); lease.flush()
            lease.seek(0)
            msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        lease.close()
        raise RuntimeError('another qualification holds the owned VM lease') from error
    return lease


class OwnedVMWatch:
    def __init__(self, vm_dir, out, vbox, require_poweroff=False):
        self.vm_dir, self.out, self.vbox = Path(vm_dir).resolve(), Path(out).resolve(), str(vbox)
        self.vm = self.vm_dir.name
        assert re.fullmatch(r'openwaf-m2-24\.04-[a-f0-9]{8}', self.vm)
        assert self.vm_dir.parent.name == 'm2-vms' and self.vm_dir.parent.parent.name == 'artifacts'
        assert self.out.is_relative_to(self.vm_dir.parent.parent) and self.out != self.vm_dir
        assert self.out.is_dir()
        assert json.loads((self.vm_dir / 'result.json').read_text())['vm'] == self.vm
        self.lease = acquire_lease(self.vm_dir / 'qualification.lock')
        self.uuid = None
        try:
            self.before = self.info()
            assert not require_poweroff or self.before['VMState'] == 'poweroff', 'diagnostic requires an idle powered-off guest'
            self.uuid = self.before['UUID']
            self.serial = self.vm_dir / 'serial.log'
            uart = self.before.get('uartmode1', '')
            assert uart.startswith('file,') and Path(uart[5:]).resolve() == self.serial
            assert not self.serial.is_symlink()
            if self.before['VMState'] == 'poweroff' and self.serial.exists():
                # Preserve the previous boot before arming a fresh serial log.
                prior = self.out / 'prior-serial.private.log'
                assert not prior.exists()
                shutil.copyfile(self.serial, prior)
                assert hashlib.sha256(prior.read_bytes()).digest() == hashlib.sha256(self.serial.read_bytes()).digest()
                self.serial.write_bytes(b'')
            self.watch = SerialWatch(self.serial)
            (self.out / 'vm-before.private.json').write_text(json.dumps(self.before, indent=2) + '\n')
        except BaseException:
            self.close()
            raise

    def raw(self, *arguments, timeout=15, check=True):
        return subprocess.run([self.vbox, *map(str, arguments)], capture_output=True,
                              text=True, timeout=timeout, check=check)

    def info(self):
        values = parse_info(self.raw('showvminfo', self.vm, '--machinereadable').stdout)
        assert Path(values['CfgFile']).resolve().is_relative_to(self.vm_dir)
        if self.uuid is not None:
            assert values['UUID'] == self.uuid, 'owned VM identity changed'
        return values

    def start(self):
        state = self.info()['VMState']
        assert state in ['running', 'poweroff']
        if state == 'poweroff':
            self.raw('startvm', self.vm, '--type', 'headless', timeout=60)

    def run(self, argv, timeout=120):
        return watched_run(argv, self.watch, timeout)

    def wait_ssh(self, ssh, timeout=180):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                result = self.run([*ssh, 'true'], timeout=min(8, max(.1, deadline-time.monotonic())))
                if result.returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(.5)
        raise TimeoutError('owned guest SSH boot deadline exceeded')

    def shutdown(self, ssh, grace=30):
        result = dict(forced_poweroff=False, vm_powered_off=False)
        try:
            if self.info()['VMState'] == 'running' and not self.watch.failure:
                try:
                    subprocess.run([*map(str, ssh), 'sudo poweroff'], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=8)
                except subprocess.TimeoutExpired:
                    pass
                deadline = time.monotonic() + grace
                while time.monotonic() < deadline and self.info()['VMState'] != 'poweroff':
                    time.sleep(.5)
            if self.info()['VMState'] != 'poweroff':
                self.raw('controlvm', self.vm, 'poweroff', timeout=30)
                result['forced_poweroff'] = True
            result['vm_powered_off'] = self.info()['VMState'] == 'poweroff'
            return result
        finally:
            for source, name in [(self.serial, 'serial.private.log'),
                    (self.vm_dir / self.vm / 'Logs/VBox.log', 'virtualbox.private.log')]:
                if source.is_file():
                    shutil.copyfile(source, self.out / name)
            result['serial_kernel_panic'] = bool(self.watch.failure)
            (self.out / 'vm-cleanup.json').write_text(json.dumps(result, indent=2) + '\n')

    def close(self):
        if self.lease is not None:
            self.lease.close()
            self.lease = None
