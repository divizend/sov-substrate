#!/usr/bin/env bash
# End-to-end acceptance demo. Runs offline on any machine with Node >= 22 and git.
# Every step prints real output; the script stops at the first unexpected failure.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
SOV="node $REPO/bin/sov"
W="${1:-$(mktemp -d /tmp/sov-acceptance-XXXX)}"; mkdir -p "$W"
PORT="${PORT:-18080}"
export SOV_PASSPHRASE='correct horse battery staple'
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
expect_fail() { if "$@"; then echo "UNEXPECTED SUCCESS: $*"; exit 1; else echo "(failed as expected)"; fi; }
cd "$REPO"
sed "s/18080/$PORT/g" demo/personal.sov > "$W/personal.sov"

step "1. Bootstrap two independent participants on this machine (no install step; the Hydra kernel is fetched and verified once)"
$SOV kernel
$SOV --home "$W/alice" init --shares 3 --threshold 2 --json > "$W/alice-init.json"
node -e 'const d=require(process.argv[1]); console.log("alice:", d.did); require("fs").writeFileSync(process.argv[2], d.recoveryShares[0]+"\n"+d.recoveryShares[2]+"\n")' "$W/alice-init.json" "$W/two-of-three-shares.txt"
$SOV --home "$W/bob" init --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log("bob:  ", JSON.parse(s).did))'

step "2. Bob authors a piece independently and publishes it as a signed bundle (criterion 7)"
$SOV --home "$W/bob" add demo/bob/reading.hydra
$SOV --home "$W/bob" publish content/reading-list --out "$W/reading-list.bundle.json"

step "3. Alice adds the standard pieces, written in Hydra and parsed by the official Hydra kernel (type-checked, contracts and tests run on add)"
$SOV --home "$W/alice" add pieces/*.hydra

step "4. Alice imports Bob's piece: refused while Bob is untrusted, refused when tampered, accepted when trusted (criterion 8)"
expect_fail $SOV --home "$W/alice" import "$W/reading-list.bundle.json"
node -e 'const f=process.argv[1],b=JSON.parse(require("fs").readFileSync(f));const p=b.objects[b.root];p.summary+=" (tampered)";require("fs").writeFileSync(f+".tampered",JSON.stringify(b))' "$W/reading-list.bundle.json"
expect_fail $SOV --home "$W/alice" import "$W/reading-list.bundle.json.tampered" --trust bob
$SOV --home "$W/alice" import "$W/reading-list.bundle.json" --trust bob

step "5. Discover pieces by words and by type (criterion 2)"
$SOV --home "$W/alice" search reading list
$SOV --home "$W/alice" search out:resource in:'(list (record (path string)'

step "6. Validate before execution: a broken composition is explained, not executed (criterion 3)"
sed -e 's/(wire reading.notes pages.notes)/(wire reading.notes site.pages)/' "$W/personal.sov" > "$W/broken.sov"
expect_fail $SOV --home "$W/alice" validate "$W/broken.sov"
$SOV --home "$W/alice" validate "$W/personal.sov"

step "7. Deploy the composed system: sign revision 1 and reconcile the world (criterion 4)"
$SOV --home "$W/alice" apply "$W/personal.sov" -m "initial personal infrastructure"
SOV_SECRET_VALUE='https://ntfy.example/topic-only-alice-knows' $SOV --home "$W/alice" secret-set ntfy-url
$SOV --home "$W/alice" apply
$SOV --home "$W/alice" serve --port "$PORT" > "$W/serve.log" 2>&1 &
SERVER=$!; trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$PORT/.sov/commons/index" >/dev/null && break; sleep 0.1; done
curl -sf -H 'Host: home.example' "http://127.0.0.1:$PORT/" | grep -o '<h1>[^<]*</h1>'
curl -sf -H 'Host: home.example' "http://127.0.0.1:$PORT/api/hello/Julian"; echo
curl -sf -H 'Host: home.example' "http://127.0.0.1:$PORT/kg.nt"
$SOV --home "$W/alice" check
echo "secret file mode: $(stat -c %a "$W/alice/world/etc/sov/notify-url"); secret in the store as plaintext? $(grep -rl 'topic-only-alice-knows' "$W/alice/objects" >/dev/null && echo YES || echo no)"

step "8. Inspect the complete dependency and permission structure (criterion 5)"
$SOV --home "$W/alice" inspect
$SOV --home "$W/alice" query 'depends(?piece, ?dep)' | head -12

step "9. Modify one thing without touching anything else (criterion 6)"
sed -e 's/(set greeting "Hello")/(set greeting "Servus")/' "$W/personal.sov" > "$W/personal-v2.sov"
$SOV --home "$W/alice" propose "$W/personal-v2.sov"
$SOV --home "$W/alice" apply "$W/personal-v2.sov" -m "friendlier greeting"
sleep 0.2; curl -sf -H 'Host: home.example' "http://127.0.0.1:$PORT/api/hello/Julian"; echo
$SOV --home "$W/alice" log

step "10. Encrypted backup, then recovery on a fresh home from 2 of 3 Shamir shares (criterion 9)"
$SOV --home "$W/alice" backup --out "$W/alice.backup.json"
grep -q 'topic-only-alice-knows' "$W/alice.backup.json" && { echo "backup leaks plaintext"; exit 1; } || echo "backup contains no plaintext secret"
SOV_PASSPHRASE='a new passphrase on the new machine' $SOV restore "$W/alice.backup.json" --home "$W/fresh-machine" --shares "$W/two-of-three-shares.txt"
SOV_PASSPHRASE='a new passphrase on the new machine' $SOV --home "$W/fresh-machine" apply
diff -r "$W/alice/world" "$W/fresh-machine/world" && echo "restored world is byte-identical to the original"

step "11. Attacks: a tampered object and a replayed older HEAD are rejected"
HEADREV=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1])).revision.slice(7))' "$W/fresh-machine/refs/HEAD.json")
OBJ="$W/fresh-machine/objects/${HEADREV:0:2}/${HEADREV:2}.json"; cp "$OBJ" "$W/obj.bak"; sed -i 's/friendlier greeting/harmless edit/' "$OBJ"
SOV_PASSPHRASE='a new passphrase on the new machine' expect_fail $SOV --home "$W/fresh-machine" status
cp "$W/obj.bak" "$OBJ"
OLD=$($SOV --home "$W/alice" log --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const c=JSON.parse(s);console.log(c[c.length-1].hash)})')
cp "$W/alice/refs/HEAD.json" "$W/head.bak"
node -e 'const fs=require("fs"),f=process.argv[1],h=JSON.parse(fs.readFileSync(f));h.revision=process.argv[2];fs.writeFileSync(f,JSON.stringify(h))' "$W/alice/refs/HEAD.json" "$OLD"
expect_fail $SOV --home "$W/alice" status
cp "$W/head.bak" "$W/alice/refs/HEAD.json"

step "12. Everything above ran without an AI or a central registry; the only download was the pinned Hydra kernel, once (criterion 10)"
echo "workspace: $W"
