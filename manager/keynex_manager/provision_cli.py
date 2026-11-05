"""Command-line attestation provisioning — the GUI Dev tab's
generate/install/show actions without the GUI, for scripted use. Runs
wherever the manager does: PC/SC on Windows (plain cmd.exe) and Linux,
raw CCID on stock macOS.

    keynex-provision install                 # dev identity -> device
    keynex-provision install --dir keys\\v2-attestation
    keynex-provision show                    # cert the device really signs with

install talks to the admin applet over the smart-card channel, so it
needs no Administrator rights on Windows. show reads the cert back by
making a dummy FIDO credential over HID, which on Windows requires an
elevated (Administrator) prompt and a button touch."""

import argparse
import getpass
import sys

from .device import attestation
from .transport import detect
from .transport.base import DeviceNotFound


def _cmd_install(args) -> int:
    pin = args.admin_pin or getpass.getpass("Admin PIN: ")
    key, cert_der, _ = attestation.ensure_identity(args.dir)
    t = detect.find_transport()
    try:
        attestation.install(t, pin, key, cert_der)
    finally:
        t.close()
    print(f"Attestation key + cert installed (identity: {args.dir})")
    print("NOTE: development identity — production devices need per-batch "
          "certs from the real KeyNex CA.")
    return 0


def _cmd_show(args) -> int:
    print("Reading the cert via a dummy credential — touch the key when it "
          "blinks.")
    cert = attestation.read_installed_cert(args.fido_pin)
    print(f"Subject: {cert.subject.rfc4514_string()}")
    print(f"Issuer:  {cert.issuer.rfc4514_string()}")
    print(f"Serial:  {cert.serial_number:x}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="keynex-provision",
        description="Install or inspect the KeyNex FIDO2 attestation "
                    "identity from the command line.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser(
        "install",
        help="generate (or reuse) an attestation identity and write it to "
             "the device")
    pi.add_argument(
        "--dir", default=attestation.DEFAULT_OUT_DIR,
        help="identity directory holding att-key.pem / att-cert.der / "
             f"root-cert.pem (default: {attestation.DEFAULT_OUT_DIR}; "
             "generated there if missing)")
    pi.add_argument("--admin-pin", help="admin applet PIN (prompted if omitted)")
    pi.set_defaults(func=_cmd_install)

    ps = sub.add_parser("show",
                        help="read the attestation cert off the device")
    ps.add_argument("--fido-pin", help="FIDO2 PIN, if the device has one set")
    ps.set_defaults(func=_cmd_show)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (DeviceNotFound, RuntimeError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
