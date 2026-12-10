"""Local Ed25519 approvals. Only a password-authorized socket request can change trust."""
import hashlib
import json
import os
import re
import subprocess
import time

import cable

LIMIT = 12
KEY_ID = re.compile(r"[0-9a-f]{64}")
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
DER_SIZE = len(ED25519_PREFIX) + 32


def identity(der):
    if len(der) != DER_SIZE or not der.startswith(ED25519_PREFIX):
        raise cable.Invalid("Expected an Ed25519 public key.")
    return hashlib.sha256(der).hexdigest()


def legacy_der(path):
    if not path.is_file():
        return None
    out = subprocess.run([cable.OPENSSL, "pkey", "-pubin", "-in", str(path),
                          "-pubout", "-outform", "DER"], capture_output=True, timeout=4)
    if out.returncode:
        raise cable.Invalid("The preconfigured signing key is invalid.")
    identity(out.stdout)
    return out.stdout


def read_json(path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def save(path, value):
    tmp = path.with_suffix(".new")
    with tmp.open("w") as file:
        json.dump(value, file, separators=(",", ":"))
        file.flush()
        os.fsync(file.fileno())
    tmp.replace(path)


def once_path(run, wired):
    return run / ("signer-once-wired" if wired else "signer-once-usb")


def clear_once(run, wired):
    once_path(run, wired).unlink(missing_ok=True)


class Approvals:
    def __init__(self, state, run, legacy):
        self.database = state / "signers.json"
        self.run = run
        self.legacy = legacy
        self.data = read_json(self.database, {"approved": {}, "forgotten_legacy": []})

    def approved(self):
        result = dict(self.data["approved"])
        try:
            legacy = legacy_der(self.legacy)
        except cable.Invalid:
            legacy = None
        if legacy is not None:
            key = identity(legacy)
            if key not in self.data["forgotten_legacy"]:
                result.setdefault(key, "Preconfigured key")
        return result

    def entries(self):
        return [{"key": k, "name": v} for k, v in sorted(self.approved().items(), key=lambda i: (i[1].lower(), i[0]))]

    def remember(self, key, label):
        if key not in self.data["approved"] and len(self.data["approved"]) >= LIMIT:
            raise cable.Invalid("Remove an approved computer before adding another.")
        self.data["approved"][key] = label
        save(self.database, self.data)

    def forget(self, key):
        if key not in self.approved():
            raise cable.Invalid("This key is not approved.")
        self.data["approved"].pop(key, None)
        try:
            legacy = legacy_der(self.legacy)
        except cable.Invalid:
            legacy = None
        if legacy is not None and identity(legacy) == key and key not in self.data["forgotten_legacy"]:
            self.data["forgotten_legacy"] = [key]
        save(self.database, self.data)
        self.clear(False)
        self.clear(True)

    def grant_once(self, token, wired, expires):
        save(once_path(self.run, wired), [token, min(expires, int(time.time()) + 180)])

    def allowed_once(self, token, wired):
        saved = read_json(once_path(self.run, wired), None)
        return bool(saved and saved[0] == token and saved[1] > time.time())

    def clear(self, wired):
        once_path(self.run, wired).unlink(missing_ok=True)


def read_offer(folder, retrieve, legacy):
    retrieve("manifest.json", folder / "manifest.json", cable.MAX_MANIFEST)
    retrieve("manifest.sig", folder / "manifest.sig", 64)
    key_file = folder / "signer.der"
    try:
        retrieve("signer.der", key_file, DER_SIZE)
    except cable.NotOffered:
        # Old senders still work using the preconfigured key. It is not
        # automatically trusted if the user has forgotten it in the UI.
        der = legacy_der(legacy)
        if der is None:
            raise cable.Invalid("The sender needs the updated offer tool to share its key.") from None
        key_file.write_bytes(der)
    der = key_file.read_bytes()
    key = identity(der)
    metadata = cable.verify(folder, key_file)
    label = metadata.get("computer", "Cable computer")
    return metadata, key, label, token_for(folder)


def token_for(folder):
    # Bind local approval to the exact manifest and exact signing key.
    return hashlib.sha256((folder / "signer.der").read_bytes() +
                          (folder / "manifest.json").read_bytes()).hexdigest()
