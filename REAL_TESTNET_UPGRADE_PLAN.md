# Aegis402 Real Testnet Upgrade Checklist

Execution checklist only. Do not edit TypeScript, the gateway, or the web UI while following this file. Wallet exports stay outside the git tree. Never print, commit, or paste a `signKey`, seed phrase, or `.export` file.

Deadline: Encode Club portal locks **2026-12-09 23:59 UTC**. Finish the on-chain receipt and the narrated video before **2026-12-07**.

Working directory for every command below:

```bash
cd /Users/mac/GENAI/agent-earn/concordium/trusted-agents
```

## What the judge already rejected

1. Badge `#1517` (`JyP9YMpZiLonUUpnUG9Xc`) is an Active CIS-8004 token whose agent URI is `erintipiter-pixel/trusted-agent-receipts`. It is not this repository. `npm run demo:live-testnet -- --dry-run` still queries that token. Do not cite it in `SUBMISSION_READY.md`, the video narration, or the portal.
2. `demo-video/aegis402-demo-1080p.mp4` is 39.000 s, 1920x1080, 30 fps, 1170 frames, **one video stream, zero audio streams** (`ffprobe` on 2026-11-27). `demo-video/render_video.py` writes pictures only (`cv2.VideoWriter`, fourcc `mp4v`).
3. `SUBMISSION_READY.md` has GitHub Pages, submission video https://www.youtube.com/watch?v=muiGNDNXgh8, and a Drive mirror. It has no `https://ccdexplorer.io/testnet/transaction/<hash>` from a wallet we control.

`@x402/concordium` `getExplorerTxUrl` prints:

```text
https://ccdexplorer.io/testnet/transaction/<tx-hash>
https://ccdexplorer.io/testnet/account/<account>
```

Network the scripts use: Testnet CAIP-2 `ccd:4221332d34e1694168c2a0c0b3fd0f27`, gRPC `grpc.testnet.concordium.com:20000`, CIS-8004 `<12802,0>`, CIS-8 `<12801,0>`.

## What the current live script actually submits

`scripts/run-live-testnet-demo.ts` without `--dry-run`:

- `--register-only` / `--single-tx` sends only the CIS-8004 `register`. A bare run then also settles.
- Sends one CIS-8004 `<12802,0>` `CIS-8004.register` from the **owner** account, unless `AEGIS_SKIP_MINT=1`. The parameter uses the live schema: `agent_uri` and `metadata_hash` as options (`metadata_hash` is 32 bytes, fed from MCP-style `metadata_hash_hex`), `external_reference` `None`, and `initial_metadata` `[]`.
- Hashes a local 6-field Agent Card. It does not upload the card. Default URI is the GitHub Pages card URL.
- Creates an ephemeral EVM key and signs CIS-8 bytes **locally**. It does not send a CIS-8 `<12801,0>` transaction. The receipt field `cis8TxHash` stays `null`. Do not claim a CIS-8 explorer link from this run.
- Settles one sponsored CCD payment of `10000` microCCD (`0.01` CCD). Payer signs. Sponsor pays the fee.
- Writes public fields only to `docs/live-testnet-receipt.json`.

Account rules enforced by `validateThreeAccountTopology`:

| Role | Rule | Minimum balance |
| --- | --- | --- |
| Owner | CIS-8004 sender. Default `payTo` when it differs from payer and sponsor. | 5 CCD (`5_000_000` microCCD), skipped only when `AEGIS_SKIP_MINT=1` |
| Payer | x402 sender. Must differ from `payTo` (Rule 4). | `0.01` CCD (`10_000` microCCD) |
| Sponsor | `feePayer`. Must differ from payer and from `payTo` (Rule 9). | 2 CCD (`2_000_000` microCCD) |

Leave `AEGIS_RECIPIENT_ACCOUNT` unset so `payTo` is the owner.

The card the script hashes is exactly this shape (`JSON.stringify(payload, null, 2)`, no extra trailing newline). `url` must equal `AEGIS_AGENT_URI`:

```json
{
  "name": "Aegis402 Live Testnet Agent",
  "description": "Concordium Trusted Agents Hackathon live CIS-8004 + CIS-8 + x402 agent",
  "url": "<AEGIS_AGENT_URI>",
  "version": "1.0.0",
  "x402Support": true,
  "active": true
}
```

That body has no Concordium badge extension. A later `check-badge` call will match `metadata_hash` and still report `badgePresent: false` until a follow-up source change writes the extension after the new token id exists. This checklist does not pretend otherwise. The portal proof for this pass is the owner’s CIS-8004 register transaction plus the sponsored CCD settlement, both on CCDExplorer.

## 0. Tooling check

```bash
node -v
npm -v
ffmpeg -version | head -n 1
ffprobe -version | head -n 1
python3 --version
ffprobe -hide_banner -show_entries stream=codec_type,codec_name -of csv "/Users/mac/GENAI/agent-earn/concordium/trusted-agents/demo-video/aegis402-demo-1080p.mp4"
```

Expect one `video,mpeg4` line and no `audio` line.

`edge-tts` is not on this machine. Install it in user space:

```bash
python3 -m pip install --user edge-tts
python3 -m edge_tts --list-voices | grep en-US-AndrewNeural
```

## 1. Free Testnet wallet and faucet

Official references:

- Wallet choice: <https://docs.concordium.com/en/mainnet/docs/guides/wallets-lp.html>
- Developer setup, testnet identity, faucet, and `.export` file: <https://docs.concordium.com/en/mainnet/tutorials/setup-env.html>
- Faucet limits: <https://docs.concordium.com/en/mainnet/docs/plt/setup-guide/request-ccd.html>

Use **Concordium Wallet for Web** (Chromium: Chrome, Brave, Opera, or Edge). Desktop Wallet needs a Ledger and is the wrong tool for this script.

1. Install the extension from the link on the setup-env page. Create a new wallet. Write the seed phrase on paper. Do not put it in the repo, chat, or `SUBMISSION_READY.md`.
2. Switch the extension to **Testnet**. Create an identity with the **Concordium testnet identity provider**. Testnet does not ask for a real ID document. A mainnet identity will not fund these accounts.
3. Create **three** single-signature accounts on that identity. Name them `aegis-owner`, `aegis-payer`, and `aegis-sponsor`. Threshold must stay 1. The preflight rejects any account or credential threshold other than 1.
4. Faucet each account **before any transfer**. Official rule: Request CCD works once per account, and only when that account has no incoming transactions. On each account open **Activity**, then **Request CCD**. The PLT doc says the credit is 20,000 CCD. The developer setup doc says 2,000 CCD. Either amount clears the 5 CCD / 2 CCD / 0.01 CCD floors. If the button is missing, the account already has an incoming transfer and needs a fresh account.
5. Export each private key as a file, not as clipboard text. On the account: **Export** next to Private key, enter the passcode, **Show private key**, then **Export**. Concordium names the file `<ACCOUNT_ADDRESS>.export`.
6. Move the three files out of Downloads and lock them down:

```bash
mkdir -p "$HOME/.concordium-aegis402-testnet"
chmod 700 "$HOME/.concordium-aegis402-testnet"
mv "$HOME/Downloads/"*.export "$HOME/.concordium-aegis402-testnet/"
chmod 600 "$HOME/.concordium-aegis402-testnet/"*.export
```

Rename by role after you match each address in the wallet UI. Example names:

```text
$HOME/.concordium-aegis402-testnet/owner.export
$HOME/.concordium-aegis402-testnet/payer.export
$HOME/.concordium-aegis402-testnet/sponsor.export
```

7. Schema check. This prints environment, address, threshold, and key length. It does not print the key. Each line must be `testnet`, threshold `1`, signKey length `64`.

```bash
python3 - << 'PY'
import json, pathlib
root = pathlib.Path.home() / ".concordium-aegis402-testnet"
for name in ("owner.export", "payer.export", "sponsor.export"):
    w = json.loads((root / name).read_text())
    key = w["value"]["accountKeys"]["keys"]["0"]["keys"]["0"]
    print(
        name,
        w.get("environment"),
        w["value"]["address"],
        "acctThreshold", w["value"]["accountKeys"].get("threshold"),
        "signKeyLen", len(key.get("signKey", "")),
    )
PY
```

Add this directory to the local ignore list if it ever sits inside the repo. Do not `git add` any `.export`.

## 2. Offline preflight, then read-only dry run

```bash
npm ci
npm run typecheck
npm run build
npm run preflight:testnet
npm run test:unit
```

`npm run preflight:testnet` with no wallet env uses ephemeral mock wallets. Then validate the three real exports. A failing preflight must stop the live run.

```bash
export CONCORDIUM_OWNER_WALLET_JSON_PATH="$HOME/.concordium-aegis402-testnet/owner.export"
export CONCORDIUM_PAYER_WALLET_JSON_PATH="$HOME/.concordium-aegis402-testnet/payer.export"
export CONCORDIUM_SPONSOR_WALLET_JSON_PATH="$HOME/.concordium-aegis402-testnet/sponsor.export"
npm run preflight:testnet
npm run demo:live-testnet -- --dry-run
```

Dry-run success only proves gRPC connectivity and the offline firewall. Its `Live #1517` line is the foreign badge. Ignore that token id.

Optional bundle form, same three objects, still outside git:

```bash
# CONCORDIUM_ACCOUNTS_BUNDLE_PATH=/absolute/path/3-accounts.json
# JSON shape: { "owner": <export object>, "payer": <export object>, "sponsor": <export object> }
```

## 3. Host `agent-card.json` before the mint

Pick one public HTTPS URL and use it in both the file and the env var. Byte-exact hosting is `raw.githubusercontent.com`. GitHub Pages also works after the file is on the published branch. Do not use `http://127.0.0.1:4040`.

```bash
export AEGIS_AGENT_URI="https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json"
mkdir -p /tmp/aegis402-card
AEGIS_AGENT_URI="$AEGIS_AGENT_URI" node --input-type=module -e '
const uri = process.env.AEGIS_AGENT_URI;
const payload = {
  name: "Aegis402 Live Testnet Agent",
  description: "Concordium Trusted Agents Hackathon live CIS-8004 + CIS-8 + x402 agent",
  url: uri,
  version: "1.0.0",
  x402Support: true,
  active: true,
};
process.stdout.write(JSON.stringify(payload, null, 2));
' > /tmp/aegis402-card/agent-card.json
shasum -a 256 /tmp/aegis402-card/agent-card.json
```

Publish that file at `.well-known/agent-card.json` on `main` of `alphonshhhomenicmtu/aegis402-concordium`. That is a static file add, not a TypeScript edit. After GitHub shows the file:

```bash
curl -fsSL "$AEGIS_AGENT_URI" -o /tmp/aegis402-card/remote.json
cmp /tmp/aegis402-card/agent-card.json /tmp/aegis402-card/remote.json && echo BYTE_MATCH
shasum -a 256 /tmp/aegis402-card/remote.json
```

`cmp` must print `BYTE_MATCH`. A trailing newline from an editor will desync `metadata_hash`. Re-minting is required if the chain already stored a different hash. The script default is that same Pages URL:

```text
https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json
```

If you switch URL, regenerate the file. The `url` field inside the JSON changes the SHA-256.

## 4. Live mint and sponsored settlement

Same three wallet variables and `AEGIS_AGENT_URI` as above. This spends test CCD and writes a public receipt.

```bash
# One transaction: CIS-8004 register only. Does not settle x402.
npm run demo:live-testnet -- --register-only

# Two transactions: register, then sponsored 0.01 CCD settle.
npm run demo:live-testnet
```

`--single-tx` is an alias of `--register-only`. Do not set `AEGIS_SKIP_MINT=1` with either flag. `CONCORDIUM_WALLET_JSON_PATH` is rejected. Owner, payer, and sponsor must be three explicit paths, and owner must not be the payer account.

Pass conditions in the terminal:

- Three balances print, and the topology check does not throw.
- `CIS-8004 Register Tx Submitted:` plus `Explorer: https://ccdexplorer.io/testnet/transaction/...`
- `CIS-8004 Registration Finalized on ConcordiumBFT!`
- `Live x402 BFT Settlement Tx:` plus `CCDExplorer Proof: https://ccdexplorer.io/testnet/transaction/...`
- `Saved sanitized receipt to .../docs/live-testnet-receipt.json`

Read the receipt without opening wallet files:

```bash
python3 - << 'PY'
import json
r = json.load(open("docs/live-testnet-receipt.json"))
for k in (
    "timestampUtc", "network", "ownerAccount", "payerAccount",
    "sponsorAccount", "payToAccount", "cis8004TxHash", "cis8004ExplorerUrl",
    "cis8TxHash", "x402TxHash", "x402ExplorerUrl", "amountMicroCcd", "mode",
):
    print(f"{k}={r.get(k)}")
PY
```

Expect `network=ccd:4221332d34e1694168c2a0c0b3fd0f27`, `amountMicroCcd=10000`, `mode=live-testnet-bft`, `cis8TxHash=None`.

Confirm both explorer URLs answer over HTTPS:

```bash
python3 - << 'PY'
import json, subprocess
r = json.load(open("docs/live-testnet-receipt.json"))
for url in (r["cis8004ExplorerUrl"], r["x402ExplorerUrl"]):
    subprocess.run(["curl", "-sI", "--max-time", "25", url], check=False)
PY
```

On the CIS-8004 transaction page, copy the new token id from the contract event. That id replaces `#1517`. Then:

```bash
# TOKEN=<id copied from the register transaction>
curl -fsSL "https://agent-registry-mcp.concordium.com/v1/check-badge/${TOKEN}?network=testnet"
curl -fsSL "https://agent-registry-indexer.concordium.com/agents?network=testnet&limit=50" \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); owner=sys.argv[1];
print([a for a in r.get("agents", []) if owner in json.dumps(a)][:3])' \
  "$(python3 -c 'import json; print(json.load(open("docs/live-testnet-receipt.json"))["ownerAccount"])')"
```

The check-badge body should show our `AEGIS_AGENT_URI` and a `metadata_hash` equal to `shasum -a 256` of the hosted card. `badgePresent` may still be false. Say that in the portal note. Do not write `#1517`.

Account pages for the write-up:

```text
https://ccdexplorer.io/testnet/account/<ownerAccount>
https://ccdexplorer.io/testnet/account/<payerAccount>
https://ccdexplorer.io/testnet/account/<sponsorAccount>
```

## 5. Narration plus CCDExplorer video

Build audio from `demo-video/NARRATION_SCRIPT.md`. Scene lengths in `demo-video/render_video.py` are 4 + 7 + 8 + 8 + 7 + 5 = 39 seconds. Add a 6 second explorer card after that. Total target about 45 seconds, under the 3 minute portal cap.

```bash
mkdir -p /tmp/aegis-narr
VOICE=en-US-AndrewNeural

python3 -m edge_tts --voice "$VOICE" --text "Aegis402 upgrades existing Ethereum and Solana AI agents with accountable Concordium identity, zero-PII Verify and Access checks, gas-sponsored x402 CCD settlement, and EU AI Act Article 12 audit trails." --write-media /tmp/aegis-narr/01.mp3

python3 -m edge_tts --voice "$VOICE" --text "On Concordium Testnet, Aegis402 queries live gRPC v2 consensus and verifies CIS-8004 contract 12802 and CIS-8 contract 12801. The badge on screen in this cut is a public registry sample. Our own registration is the CCDExplorer transaction at the end." --write-media /tmp/aegis-narr/02.mp3

python3 -m edge_tts --voice "$VOICE" --text "When an agent requests a protected resource, it answers a zero-knowledge age check without revealing personal data, and settles atomic CCD through the 9-rule x402 Concordium sponsored facilitator." --write-media /tmp/aegis-narr/03.mp3

python3 -m edge_tts --voice "$VOICE" --text "The Breaker Lab fires five exploits: rogue unbound keys, tampered Agent Cards, revoked badges, underage proofs, and expired x402 payloads. All five close with no policy bypass." --write-media /tmp/aegis-narr/04.mp3

python3 -m edge_tts --voice "$VOICE" --text "Every allow and deny decision is sealed with SHA-256 under Regulation EU 2024/1689 Article 12 and exported as a tamper-evident compliance dossier." --write-media /tmp/aegis-narr/05.mp3

python3 -m edge_tts --voice "$VOICE" --text "Aegis402 is open source under Apache-2.0. The next card is our own Concordium Testnet settlement on CCDExplorer." --write-media /tmp/aegis-narr/06.mp3

python3 -m edge_tts --voice "$VOICE" --text "This CCDExplorer page is our owner account register on CIS-8004 and the sponsored 0.01 CCD settlement. The transaction hashes are in docs/live-testnet-receipt.json." --write-media /tmp/aegis-narr/07.mp3
```

Pad each clip to its scene length. If `ffprobe` shows a clip longer than its slot, regenerate that line or apply `atempo` between 1.00 and 1.08. Do not trim the picture to fit a long line.

```bash
pad_one() {
  local src="$1" sec="$2" dst="$3"
  ffmpeg -y -i "$src" -af "apad=whole_dur=${sec}" -t "$sec" -c:a aac -b:a 160k "$dst"
}
pad_one /tmp/aegis-narr/01.mp3 4  /tmp/aegis-narr/01.m4a
pad_one /tmp/aegis-narr/02.mp3 7  /tmp/aegis-narr/02.m4a
pad_one /tmp/aegis-narr/03.mp3 8  /tmp/aegis-narr/03.m4a
pad_one /tmp/aegis-narr/04.mp3 8  /tmp/aegis-narr/04.m4a
pad_one /tmp/aegis-narr/05.mp3 7  /tmp/aegis-narr/05.m4a
pad_one /tmp/aegis-narr/06.mp3 5  /tmp/aegis-narr/06.m4a
pad_one /tmp/aegis-narr/07.mp3 6  /tmp/aegis-narr/07.m4a

printf "file '%s'\n" /tmp/aegis-narr/0{1,2,3,4,5,6,7}.m4a > /tmp/aegis-narr/list.txt
ffmpeg -y -f concat -safe 0 -i /tmp/aegis-narr/list.txt -c copy /tmp/aegis-narr/narration.m4a
ffprobe -hide_banner -show_entries format=duration -show_entries stream=codec_type,codec_name /tmp/aegis-narr/narration.m4a
```

Capture the x402 explorer page after it shows the finalized transaction. Save the PNG here:

```text
docs/screenshots/05-ccdexplorer-tx.png
```

The address bar in the shot must be `https://ccdexplorer.io/testnet/transaction/` plus the `x402TxHash` from the receipt. A second shot of the CIS-8004 register tx can be `docs/screenshots/06-ccdexplorer-register.png`.

Make a 6 second card from the settlement screenshot and append it. This does not edit `render_video.py`.

```bash
ffmpeg -y -loop 1 -i docs/screenshots/05-ccdexplorer-tx.png \
  -f lavfi -t 6 -i anullsrc=channel_layout=stereo:sample_rate=48000 \
  -vf "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=0x070b12" \
  -r 30 -c:v libx264 -pix_fmt yuv420p -t 6 \
  -c:a aac -b:a 160k /tmp/aegis-narr/explorer-card.mp4

ffmpeg -y -i demo-video/aegis402-demo-1080p.mp4 -c:v libx264 -pix_fmt yuv420p -an /tmp/aegis-narr/silent-h264.mp4

printf "file '%s'\n" /tmp/aegis-narr/silent-h264.mp4 /tmp/aegis-narr/explorer-card.mp4 > /tmp/aegis-narr/vlist.txt
ffmpeg -y -f concat -safe 0 -i /tmp/aegis-narr/vlist.txt -c copy /tmp/aegis-narr/picture.mp4

ffmpeg -y -i /tmp/aegis-narr/picture.mp4 -i /tmp/aegis-narr/narration.m4a \
  -map 0:v:0 -map 1:a:0 \
  -c:v copy -c:a aac -b:a 160k -shortest \
  -movflags +faststart \
  demo-video/aegis402-demo-1080p-narrated.mp4

ffprobe -hide_banner -show_entries stream=codec_type,codec_name,duration -of compact demo-video/aegis402-demo-1080p-narrated.mp4
```

Pass condition: one video stream and one audio stream, duration about 45 seconds, playback has audible speech under the six scenes and under the explorer card. Keep the old silent file so the diff is obvious. The 02:15 queue sends `aegis402-demo-narrated-1080p.mp4`, not `aegis402-demo-1080p-narrated.mp4`. Replace the YouTube and Drive links in the portal. The submission video is https://www.youtube.com/watch?v=muiGNDNXgh8. The silent id is retired.

## 6. Paste our explorer URLs into the submission packet

After the receipt exists, edit `SUBMISSION_READY.md` by hand. Add a section that contains only public data:

- `cis8004ExplorerUrl`
- `x402ExplorerUrl`
- owner, payer, sponsor, and payTo account addresses
- `amountMicroCcd` `10000`
- the new token id from the register event
- `AEGIS_AGENT_URI` and the SHA-256 of the hosted card
- one sentence that `#1517` / `JyP9YMpZiLonUUpnUG9Xc` is not this project
- one sentence that this run did not submit a CIS-8 transaction
- the new narrated video URL

Suggested portal CCDExplorer field, one line, the settlement proof:

```text
https://ccdexplorer.io/testnet/transaction/<x402TxHash>
```

Put the register URL in the technical description next to it.

## 7. Stop line

Do not start the live command until sections 1 through 3 pass. Do not commit `.export` files. Do not describe badge `#1517` as ours. Do not submit the silent mp4. A CIS-8 on-chain bind and a badge-extension card that survives `check-badge` need a later source change after the new token id is known. That change is outside this checklist.
