"""Virtual CA mutation tests: paths are labels under tmp_path, never OS files."""
import importlib.util
from pathlib import Path, PurePosixPath
import sys

import pytest


@pytest.fixture
def virtual_setup(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("followup_virtual_setup", Path(__file__).resolve().parents[1] / "setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    files, mutations = {}, []
    prefix = PurePosixPath(tmp_path.as_posix())

    class VirtualPath:
        def __init__(self, value=prefix):
            self.value = PurePosixPath(value)

        def __truediv__(self, name):
            return VirtualPath(self.value / name)

        @property
        def parent(self):
            return VirtualPath(self.value.parent)

        def exists(self):
            return str(self.value.relative_to(prefix)) in files

        def mkdir(self, **kwargs):
            mutations.append(("mkdir", str(self.value)))

        def replace(self, destination):
            source = str(self.value.relative_to(prefix))
            target = str(destination.value.relative_to(prefix))
            files[target] = files.pop(source)
            mutations.append(("replace", target))

    monkeypatch.setattr(setup, "ROOT", VirtualPath())
    monkeypatch.setattr(setup.os, "chmod", lambda *args: None)
    monkeypatch.setattr(sys, "argv", ["setup.py"])
    return setup, files, mutations


@pytest.mark.parametrize("force", [False, True])
def test_fresh_setup_obeys_shared_ca_guard_before_mutation(virtual_setup, monkeypatch, force):
    setup, files, mutations = virtual_setup
    calls = []

    def refuse(targets, *, force=False):
        calls.append(force)
        return False

    class ReachedUnguardedCrypto(Exception):
        pass

    def stop():
        raise ReachedUnguardedCrypto()

    monkeypatch.setattr(setup, "guard_ca_changes", refuse, raising=False)
    monkeypatch.setattr(setup, "generate_ecdsa_key", stop)
    monkeypatch.setattr(sys, "argv", ["setup.py"] + (["--force"] if force else []))
    try:
        result = setup.main()
    except ReachedUnguardedCrypto:
        result = None
    assert calls == [force]
    assert result == 1 and mutations == []


def test_legacy_migration_obeys_shared_ca_guard_before_mutation(virtual_setup, monkeypatch):
    setup, files, mutations = virtual_setup
    files.update({"keys/tls_chain.pem": b"fake", "keys/issuer_key.pem": b"fake-legacy"})
    calls = []

    def refuse(targets, *, force=False):
        calls.append(force)
        return False

    monkeypatch.setattr(setup, "guard_ca_changes", refuse, raising=False)
    assert not setup.complete_existing_provisioning()
    assert calls == [False] and not mutations
    assert files["keys/issuer_key.pem"] == b"fake-legacy"


@pytest.mark.parametrize("exists,force,allowed", [(True, False, False), (True, True, True), (False, False, True)])
def test_shared_guard_requires_force_only_to_replace_existing_target(virtual_setup, exists, force, allowed):
    setup, files, mutations = virtual_setup
    if exists:
        files["ca_offline/root_ca_key.pem"] = b"fake-preserved"
    assert setup.guard_ca_changes([setup.ROOT / "ca_offline" / "root_ca_key.pem"], force=force) is allowed
    assert mutations == []
