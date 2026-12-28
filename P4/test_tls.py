"""Ephemeral credentials shared by the integration suites, never served."""
import atexit
import hashlib
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

_temp = tempfile.TemporaryDirectory(prefix="nfsd-tls-")
atexit.register(_temp.cleanup)
base = Path(_temp.name)


def openssl(*args):
    subprocess.run(["openssl", *args], cwd=base, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def issue(name, purpose):
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", name+".key", "-subj", "/CN="+name,
            "-out", name+".csr")
    (base / "extensions").write_text(
        f"basicConstraints=CA:FALSE\nextendedKeyUsage={purpose}\n" +
        ("subjectAltName=IP:127.0.0.1\n" if purpose == "serverAuth" else ""))
    openssl("x509", "-req", "-in", name+".csr", "-CA", "ca.pem", "-CAkey",
            "ca.key", "-CAcreateserial", "-days", "1", "-extfile", "extensions",
            "-out", name+".pem")


openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", "ca.key", "-subj", "/CN=test-ca", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.pem")
issue("server", "serverAuth")
contexts = {}
for name in ("reader", "writer", "unknown", None):
    ctx = ssl.create_default_context(cafile=str(base / "ca.pem"))
    if name:
        issue(name, "clientAuth")
        ctx.load_cert_chain(base / (name+".pem"), base / (name+".key"))
        if name != "unknown":
            der = ssl.PEM_cert_to_DER_cert((base / (name+".pem")).read_text())
            with (base / "policy").open("a") as policy:
                print(name, name, hashlib.sha256(der).hexdigest(), file=policy)
    contexts[name] = ctx

server_args = [base / f for f in ("server.pem", "server.key", "ca.pem", "policy")]


def connect(address, timeout, identity="writer"):
    with socket.create_connection(address, timeout=timeout) as raw:
        return contexts[identity].wrap_socket(raw, server_hostname=address[0])
