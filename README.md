# cardano-wallet-rescue

[日本語](README.ja.md)

Move everything (ADA and native tokens such as NIGHT) out of a **compromised Cardano wallet** without ever putting ADA on the compromised address.

Built after the June 2026 SecondFi wallet incident, for victims whose wallets still held NIGHT tokens but too little ADA to move them.

## The problem

- Sending a token on Cardano needs about 1.2 ADA attached to the output, plus a fee of about 0.2 ADA.
- A compromised wallet often holds less than that.
- Adding ADA is dangerous: the attacker holds the same keys and can sweep everything the moment it arrives.
- Midnight's Glacier Drop redemption only pays out to the original address, so redeemed NIGHT lands on the compromised address.

## How it works

A throwaway **fee wallet** pays the fee and the minimum ADA. One transaction spends **all** UTxOs of the compromised wallet together with the fee wallet's UTxOs, and has exactly **one output: your safe address**. Both wallets sign.

```
compromised wallet (tokens + little ADA) ─┐
                                           ├─> one transaction, two signatures ─> your safe wallet
throwaway fee wallet (2-3 ADA) ───────────┘
```

A Cardano transaction succeeds or fails as a whole, so there is no moment when ADA sits on the compromised address. Leftover ADA from the fee wallet also goes to your safe wallet.

## Requirements

- Linux or macOS with Python 3.9+
- Internet access to the [Koios](https://koios.rest) public API (no registration)
- The seed phrase of the compromised wallet (Shelley / CIP-1852 wallets)
- The address of a wallet you control safely (a hardware wallet is best)

## Install

```
git clone https://github.com/j-makoto-online/cardano-wallet-rescue.git
cd cardano-wallet-rescue
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 wallet_rescue.py selftest      # offline check, should print "selftest OK"
```

## Usage

```
# 1. Create the throwaway fee wallet and send 2-3 ADA to the address it prints
python3 wallet_rescue.py new-fee-wallet

# 2. Check balances (you will be asked for the compromised seed; input is hidden)
python3 wallet_rescue.py check

# 3. Build, review, and submit. Nothing is sent unless you type YES (upper case)
python3 wallet_rescue.py send --dest addr1...your-safe-address
```

The review screen shows the single output address, the amounts and the fee. Check that the output address is yours before typing `YES`.

### Options

| Option | Use it when |
| --- | --- |
| `check --scan 100` / `send --scan 100` | funds sit beyond the first 20 addresses of the wallet |
| `check --scan-accounts 5` | you are not sure which account (0, 1, 2 ...) holds the funds |
| `--account N` | the funds are in account N |
| `find --stake stake1...` | you have several seed phrases and want to know which one a stake key belongs to (offline) |
| `find --address addr1...` | before redeeming tokens to an address, confirm this tool can move them (offline) |
| `fee-address` | show the fee wallet address again |
| `--koios URL` / `KOIOS_API_TOKEN` | use another Koios endpoint or a registered token |

### Redeeming NIGHT that lands on a compromised address

1. Look up the registered destination address on the official portal.
2. Run `find --address addr1...` and continue only if it is found.
3. Put 2-3 ADA in the fee wallet.
4. Redeem on the official portal, paying the fee from a safe wallet. The compromised wallet does not need to be connected.
5. As soon as the redemption confirms, run `check` and `send`.

The tokens sit on the compromised address for a few minutes. That is a risk you accept.

## Security

- **Type seed phrases only into this tool on your own computer.** Never into a chat, a web form or a command-line argument (it would stay in your shell history).
- This tool never needs the seed phrase of your **safe** wallet, only its address.
- `fee_wallet.txt` holds the fee wallet's seed (file mode 600). Delete it once the fee wallet is empty.
- Anyone offering to "recover" your funds for you is very likely a scammer. Get this tool only from its repository.
- Read the code before you run it. It is one file.

## Limitations

- Mainnet, Shelley base addresses (CIP-1852) only
- No staking reward withdrawal
- Stops if a UTxO carries a script or datum
- A wallet with hundreds of UTxOs may exceed the transaction size limit

## License

MIT. No warranty. Use at your own risk.
