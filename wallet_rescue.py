#!/usr/bin/env python3
"""
wallet_rescue.py - Move everything out of a compromised Cardano wallet
without ever putting ADA on the compromised address.

How it works
------------
A throwaway "fee wallet" pays the fee and the minimum ADA. One transaction
spends ALL UTxOs of the compromised wallet together with the fee wallet's
UTxOs, and has exactly ONE output: your safe address. Both wallets sign.
A Cardano transaction either succeeds as a whole or fails as a whole, so
there is no moment when ADA sits on the compromised address.

Commands
--------
  new-fee-wallet   create the throwaway fee wallet (saved to fee_wallet.txt)
  fee-address      show the fee wallet's address
  check            show the compromised wallet's UTxOs and the fee wallet balance
  find             match a seed phrase to stake keys / addresses (offline)
  send             build, show, and (after you type YES) submit the rescue tx
  selftest         build a dummy transaction offline to check your setup

Chain access: Koios public API (no registration). Mainnet only.
License: MIT. No warranty. Use at your own risk.
"""

import argparse
import getpass
import json
import os
import stat
import sys
import urllib.error
import urllib.request

from pycardano import (
    Address,
    HDWallet,
    MultiAsset,
    Network,
    PaymentExtendedSigningKey,
    PaymentVerificationKey,
    Transaction,
    TransactionBody,
    TransactionInput,
    TransactionOutput,
    TransactionWitnessSet,
    Value,
    VerificationKeyWitness,
)

__version__ = "1.0.0"

NETWORK = Network.MAINNET
DEFAULT_KOIOS = "https://api.koios.rest/api/v1"
DEFAULT_FEE_FILE = "fee_wallet.txt"
DEFAULT_SCAN = 20          # addresses per role (external / internal) to scan
KOIOS_BATCH = 30           # addresses per request (public tier rejects large bodies with 413)
TTL_SLOTS = 3600           # the signed tx is valid for about one hour


# --------------------------------------------------------------------------
# Koios
# --------------------------------------------------------------------------

class Koios:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")

    def _headers(self, extra=None):
        h = {"accept": "application/json", "User-Agent": f"cardano-wallet-rescue/{__version__}"}
        tok = os.environ.get("KOIOS_API_TOKEN")
        if tok:
            h["authorization"] = f"Bearer {tok}"
        if extra:
            h.update(extra)
        return h

    def _open(self, req):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            sys.exit(f"Koios error (HTTP {e.code}) on {req.full_url}: {body}")
        except urllib.error.URLError as e:
            sys.exit(f"Cannot reach Koios ({req.full_url}): {e.reason}")

    def get(self, path):
        req = urllib.request.Request(self.base + path, headers=self._headers())
        return json.loads(self._open(req))

    def post_json(self, path, payload):
        req = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(),
            headers=self._headers({"content-type": "application/json"}),
        )
        return json.loads(self._open(req))

    def submit(self, cbor_bytes):
        req = urllib.request.Request(
            self.base + "/submittx", data=cbor_bytes,
            headers=self._headers({"content-type": "application/cbor"}),
        )
        return self._open(req).decode()

    def protocol_params(self):
        p = self.get("/cli_protocol_params")
        return int(p["txFeePerByte"]), int(p["txFeeFixed"]), int(p["utxoCostPerByte"])

    def current_slot(self):
        return int(self.get("/tip")[0]["abs_slot"])

    def address_utxos(self, addresses):
        rows = []
        for i in range(0, len(addresses), KOIOS_BATCH):
            rows += self.post_json("/address_utxos",
                                   {"_addresses": addresses[i:i + KOIOS_BATCH], "_extended": True})
        return rows


# --------------------------------------------------------------------------
# Keys and addresses (CIP-1852, Shelley base addresses)
# --------------------------------------------------------------------------

def _derive(hd, path):
    child = hd.derive_from_path(path)
    vk = PaymentVerificationKey.from_primitive(child.public_key)
    sk = PaymentExtendedSigningKey.from_hdwallet(child)
    return vk, sk


def stake_address(hd, account):
    stake_vk, _ = _derive(hd, f"m/1852'/1815'/{account}'/2/0")
    return Address(staking_part=stake_vk.hash(), network=NETWORK)


def wallet_addresses(mnemonic, account=0, scan=DEFAULT_SCAN):
    """Return [(Address, signing_key, label)] for external (0) and internal (1) roles."""
    hd = HDWallet.from_mnemonic(mnemonic.strip())
    stake_vk, _ = _derive(hd, f"m/1852'/1815'/{account}'/2/0")
    out = []
    for role in (0, 1):
        for i in range(scan):
            pay_vk, pay_sk = _derive(hd, f"m/1852'/1815'/{account}'/{role}/{i}")
            addr = Address(pay_vk.hash(), stake_vk.hash(), network=NETWORK)
            out.append((addr, pay_sk, f"{account}/{role}/{i}"))
    return out


def collect_utxos(koios, addr_list):
    """Fetch UTxOs -> [dict(input, value, sk, addr, label)]."""
    by_addr = {str(a): (a, sk, label) for a, sk, label in addr_list}
    found = []
    for r in koios.address_utxos(list(by_addr)):
        if r.get("is_spent"):
            continue
        ref = f"{r['tx_hash']}#{r['tx_index']}"
        if r.get("reference_script") or r.get("inline_datum") or r.get("datum_hash"):
            sys.exit(f"UTxO {ref} carries a script or datum. This tool does not handle it. Stopped.")
        addr, sk, label = by_addr[r["address"]]
        ma = {}
        for a in r.get("asset_list") or []:
            pol = bytes.fromhex(a["policy_id"])
            name = bytes.fromhex(a.get("asset_name") or "")
            ma.setdefault(pol, {})[name] = int(a["quantity"])
        value = Value(int(r["value"]), MultiAsset.from_primitive(ma) if ma else MultiAsset())
        tin = TransactionInput.from_primitive([r["tx_hash"], int(r["tx_index"])])
        found.append(dict(input=tin, value=value, sk=sk, addr=addr, label=label))
    return found


# --------------------------------------------------------------------------
# Transaction
# --------------------------------------------------------------------------

def _sign(body, signing_keys):
    h = body.hash()
    wits = []
    for sk in signing_keys:
        vk = sk.to_verification_key()
        if hasattr(vk, "to_non_extended"):
            vk = vk.to_non_extended()
        wits.append(VerificationKeyWitness(vk, sk.sign(h)))
    return TransactionWitnessSet(vkey_witnesses=wits)


def _build(utxos, dest, fee, ttl, signing_keys):
    total = Value(0, MultiAsset())
    for u in utxos:
        total = total + u["value"]
    out = TransactionOutput(dest, Value(total.coin - fee, total.multi_asset))
    body = TransactionBody(inputs=[u["input"] for u in utxos], outputs=[out], fee=fee, ttl=ttl)
    return Transaction(body, _sign(body, signing_keys)), out


def plan_tx(utxos, dest, params, ttl):
    """Build and sign a tx sending everything in `utxos` to `dest`.
    The fee is computed from the size of the signed tx."""
    a, b, coins_per_byte = params
    keys = {}
    for u in utxos:
        keys[str(u["sk"].to_verification_key().hash())] = u["sk"]
    signing_keys = list(keys.values())

    fee = 170_000
    for _ in range(8):
        tx, out = _build(utxos, dest, fee, ttl, signing_keys)
        need = a * len(tx.to_cbor()) + b
        if need <= fee <= need + 2_000:
            break
        fee = need + 500
    tx, out = _build(utxos, dest, fee, ttl, signing_keys)
    if a * len(tx.to_cbor()) + b > fee:
        sys.exit("Fee calculation did not converge. Stopped.")

    min_ada = (160 + len(out.to_cbor())) * coins_per_byte
    if out.amount.coin < min_ada:
        sys.exit(f"Output ADA is below the minimum (need {min_ada / 1e6:.6f} ADA, "
                 f"have {out.amount.coin / 1e6:.6f} ADA). Put more ADA in the fee wallet.")
    return tx, out, fee


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def fmt_value(value):
    parts = [f"{value.coin / 1_000_000:,.6f} ADA"]
    if value.multi_asset:
        for policy, assets in value.multi_asset.items():
            for name, qty in assets.items():
                try:
                    n = name.payload.decode("utf-8") or "(no name)"
                except Exception:
                    n = name.payload.hex()
                parts.append(f"{qty:,} {n} (policy {str(policy)[:10]}...)")
    return " / ".join(parts)


def read_seed(prompt="Seed phrase of the COMPROMISED wallet (hidden): "):
    s = getpass.getpass(prompt)
    words = s.strip().split()
    if len(words) not in (12, 15, 24):
        sys.exit(f"Got {len(words)} words. Enter a 12, 15 or 24-word seed phrase.")
    return " ".join(words)


def load_fee_mnemonic(path):
    if not os.path.exists(path):
        sys.exit(f"{path} not found. Run `new-fee-wallet` first.")
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def fee_address(path):
    return wallet_addresses(load_fee_mnemonic(path), scan=1)[0][0]


def total_of(rows):
    total = Value(0, MultiAsset())
    for u in rows:
        total = total + u["value"]
    return total


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_new_fee_wallet(args):
    if os.path.exists(args.fee_file):
        sys.exit(f"{args.fee_file} already exists. Not overwriting. Use `fee-address` to see it.")
    mnemonic = HDWallet.generate_mnemonic()
    fd = os.open(args.fee_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(mnemonic + "\n")
    print(f"Fee wallet created (throwaway). Seed saved to {args.fee_file}.")
    print("Send 2-3 ADA to this address. Do NOT send anything to the compromised wallet:\n")
    print(f"  {fee_address(args.fee_file)}\n")


def cmd_fee_address(args):
    print(fee_address(args.fee_file))


def cmd_check(args):
    koios = Koios(args.koios)
    mnemonic = read_seed()

    if args.scan_accounts:
        print("\n[Balance per account]")
        for acc in range(args.scan_accounts):
            rows = collect_utxos(koios, wallet_addresses(mnemonic, acc, args.scan))
            print(f"  account {acc}: {fmt_value(total_of(rows)) if rows else 'empty'}")
        print("\nUse --account N with `send` for an account that holds funds.")
        return

    rows = collect_utxos(koios, wallet_addresses(mnemonic, args.account, args.scan))
    print(f"\n[Compromised wallet, account {args.account}, scan {args.scan}]")
    if not rows:
        print("  No UTxO found. Empty, wrong seed, other account, or address beyond --scan.")
    for u in rows:
        print(f"  {u['label']:>8}  {str(u['addr'])[:24]}...  {fmt_value(u['value'])}")
    if rows:
        print(f"\n  Total: {fmt_value(total_of(rows))}")

    if os.path.exists(args.fee_file):
        fee_rows = collect_utxos(koios, wallet_addresses(load_fee_mnemonic(args.fee_file), scan=1))
        print("\n[Fee wallet]")
        print(f"  {fmt_value(total_of(fee_rows))}" if fee_rows
              else "  No funds yet (it can take a few minutes).")


def cmd_find(args):
    mnemonic = read_seed("Seed phrase (hidden): ")
    hd = HDWallet.from_mnemonic(mnemonic)

    if args.address:
        target = args.address.strip()
        for acc in range(args.accounts):
            for addr, _sk, label in wallet_addresses(mnemonic, acc, args.scan):
                if str(addr) == target:
                    print(f"\nFound: {label} (account/role/index). Use --account {acc} "
                          f"and a --scan larger than the index.")
                    return
        print("\nNot found within the searched range. Do NOT redeem or send to this address "
              "expecting this tool to move it.")
        return

    targets = set(args.stake or [])
    print("\n[Stake addresses derived from this seed]")
    hit = False
    for acc in range(args.accounts):
        s = str(stake_address(hd, acc))
        mark = "  <- match" if s in targets else ""
        hit = hit or bool(mark)
        print(f"  account {acc}: {s}{mark}")
    if targets and not hit:
        print("\nNo match: those stake keys belong to a different seed phrase.")


def cmd_send(args):
    dest = Address.from_primitive(args.dest)
    if dest.network != NETWORK:
        sys.exit("Destination is not a mainnet address.")

    koios = Koios(args.koios)
    mnemonic = read_seed()
    victim = collect_utxos(koios, wallet_addresses(mnemonic, args.account, args.scan))
    fee_rows = collect_utxos(koios, wallet_addresses(load_fee_mnemonic(args.fee_file), scan=1))
    if not victim:
        sys.exit("No UTxO in the compromised wallet (check --account / --scan).")
    if not fee_rows:
        sys.exit("The fee wallet has no funds. Send 2-3 ADA to it first (`fee-address`).")

    utxos = victim + fee_rows
    if any(str(u["addr"]) == str(dest) for u in utxos):
        sys.exit("Destination is one of the input addresses. Use your SAFE wallet's address.")

    tx, out, fee = plan_tx(utxos, dest, koios.protocol_params(), koios.current_slot() + TTL_SLOTS)

    print("\n================ Review ================")
    print(f"Inputs  : {len(utxos)} (compromised {len(victim)} / fee wallet {len(fee_rows)})")
    print(f"Output  : {out.address}")
    print(f"          {fmt_value(out.amount)}")
    print(f"Fee     : {fee / 1_000_000:.6f} ADA")
    print(f"Tx ID   : {tx.id}")
    print("========================================")

    with open(args.out, "w") as f:
        f.write(tx.to_cbor_hex())

    ans = input("\nCheck the output address is YOUR safe wallet. Type YES to submit: ")
    if ans.strip() != "YES":
        print(f"Not submitted. The signed tx is saved in {args.out}.")
        return
    res = koios.submit(tx.to_cbor())
    print(f"\nSubmitted: {res}")
    print(f"Check: https://cardanoscan.io/transaction/{tx.id}")


def cmd_selftest(_args):
    """Offline: two random wallets, fake UTxOs, typical mainnet parameters."""
    victim_m = HDWallet.generate_mnemonic()
    fee_m = HDWallet.generate_mnemonic()
    dest = wallet_addresses(HDWallet.generate_mnemonic(), scan=1)[0][0]
    v_addr, v_sk, v_label = wallet_addresses(victim_m, scan=1)[0]
    f_addr, f_sk, f_label = wallet_addresses(fee_m, scan=1)[0]
    policy = bytes.fromhex("00" * 28)
    token = Value(1_159_390, MultiAsset.from_primitive({policy: {b"TOKEN": 1_000_000}}))
    utxos = [
        dict(input=TransactionInput.from_primitive(["11" * 32, 0]), value=token,
             sk=v_sk, addr=v_addr, label=v_label),
        dict(input=TransactionInput.from_primitive(["22" * 32, 1]), value=Value(3_000_000),
             sk=f_sk, addr=f_addr, label=f_label),
    ]
    tx, out, fee = plan_tx(utxos, dest, (44, 155_381, 4_310), 100_000_000)
    assert len(tx.transaction_body.outputs) == 1
    assert out.amount.coin == 4_159_390 - fee
    assert len(tx.transaction_witness_set.vkey_witnesses) == 2
    Transaction.from_cbor(tx.to_cbor())
    print(f"selftest OK: fee {fee / 1e6:.6f} ADA, output {fmt_value(out.amount)}, "
          f"size {len(tx.to_cbor())} bytes")


def main():
    p = argparse.ArgumentParser(
        description="Move everything out of a compromised Cardano wallet in one transaction, "
                    "with the fee paid by a separate throwaway wallet.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--koios", default=os.environ.get("KOIOS_URL", DEFAULT_KOIOS),
                   help="Koios API base URL (default: public mainnet)")
    p.add_argument("--fee-file", default=DEFAULT_FEE_FILE,
                   help=f"file holding the fee wallet seed (default: {DEFAULT_FEE_FILE})")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("new-fee-wallet", help="create the throwaway fee wallet")
    sub.add_parser("fee-address", help="show the fee wallet address")

    c = sub.add_parser("check", help="show balances")
    c.add_argument("--account", type=int, default=0)
    c.add_argument("--scan", type=int, default=DEFAULT_SCAN, help="addresses per role to scan")
    c.add_argument("--scan-accounts", type=int, default=0, metavar="N",
                   help="list balances of accounts 0..N-1")

    f = sub.add_parser("find", help="offline: match a seed to stake keys or an address")
    f.add_argument("--stake", action="append", metavar="stake1...")
    f.add_argument("--address", metavar="addr1...")
    f.add_argument("--accounts", type=int, default=10)
    f.add_argument("--scan", type=int, default=100)

    s = sub.add_parser("send", help="build and submit the rescue transaction")
    s.add_argument("--dest", required=True, help="your SAFE wallet address (addr1...)")
    s.add_argument("--account", type=int, default=0)
    s.add_argument("--scan", type=int, default=DEFAULT_SCAN, help="addresses per role to scan")
    s.add_argument("--out", default="rescue_tx.cbor.hex", help="where to save the signed tx")

    sub.add_parser("selftest", help="offline check of the transaction builder")

    args = p.parse_args()
    {
        "new-fee-wallet": cmd_new_fee_wallet,
        "fee-address": cmd_fee_address,
        "check": cmd_check,
        "find": cmd_find,
        "send": cmd_send,
        "selftest": cmd_selftest,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
