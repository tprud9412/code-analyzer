"""지갑 로그인 · 온체인 입금 · 개인키 · 서명 대행 규칙이 틀린 코드에서만 나오는가 (analyzer/code/wallet.py).

표본의 줄 끝에 적은 `//= 규칙` 자리에서만 후보가 나와야 한다. 같은 일을 바르게 한 짝(ok)이 함께 있다.
  · 지갑 서명으로 본인을 확인하는 로그인 주소에는 '로그인 확인이 없다' 는 일반 후보를 내지 않는다
  · 개발 도구가 누구에게나 똑같이 주는 열쇠(hardhat · anvil 의 첫 계정)는 새는 비밀이 아니다
  · 배송지 주소는 지갑 주소가 아니다
표본은 이 시험을 위해 지어낸 것이고, 열쇠와 복구 구문도 아무 지갑의 것이 아니다.

  python tests/wallet_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
SRC = {
    "go": {
        "go.mod": """module w
go 1.22
require (
	github.com/gin-gonic/gin v1.9.1
	github.com/ethereum/go-ethereum v1.13.0
)
""",
        "main.go": """package main

import (
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/gin-gonic/gin"
)

type LoginReq struct {
	Address   string `json:"address"`
	Signature string `json:"signature"`
}

func main() {
	r := gin.Default()
	r.POST("/bad/login", badLogin)
	r.POST("/ok/login", okLogin)
	r.Run()
}

func badLogin(c *gin.Context) {
	var req LoginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, nil)
		return
	}
	user := findOrCreate(req.Address)
	token, _ := GenerateToken(user.ID)  //= noproof
	c.JSON(200, gin.H{"token": token})
}

func okLogin(c *gin.Context) {
	var req LoginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, nil)
		return
	}
	nonce := takeNonce(req.Address)
	pub, err := crypto.SigToPub(hashOf(nonce), sigOf(req.Signature))
	if err != nil || crypto.PubkeyToAddress(*pub).Hex() != req.Address {
		c.JSON(401, nil)
		return
	}
	token, _ := GenerateToken(findOrCreate(req.Address).ID)
	c.JSON(200, gin.H{"token": token})
}
""",
    },
    "java": {
        "pom.xml": '<project><dependencies><dependency><groupId>org.web3j</groupId><artifactId>core</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>',
        "src/main/java/w/AuthController.java": """package w;
import org.springframework.web.bind.annotation.*;
import org.web3j.crypto.*;
@RestController
@RequestMapping("/auth")
public class AuthController {
  private final UserService users; private final JwtProvider jwtProvider;
  AuthController(UserService users, JwtProvider jwtProvider) { this.users = users; this.jwtProvider = jwtProvider; }
  @PostMapping("/bad/wallet")
  public String bad(@RequestBody WalletLogin req) {
    User user = users.findByWallet(req.getWalletAddress());
    return jwtProvider.createToken(user.getId());  //= noproof
  }
  @PostMapping("/ok/wallet")
  public String ok(@RequestBody WalletLogin req) throws Exception {
    User user = users.findByWallet(req.getWalletAddress());
    java.math.BigInteger key = Sign.signedPrefixedMessageToKey(("login " + user.getNonce()).getBytes(), sig(req.getSignature()));
    if (!("0x" + Keys.getAddress(key)).equalsIgnoreCase(req.getWalletAddress())) {
      throw new IllegalStateException("서명 불일치");
    }
    users.renewNonce(user);
    return jwtProvider.createToken(user.getId());
  }
}
""",
        "src/main/java/w/WalletLogin.java": """package w;
public class WalletLogin { private String walletAddress; private String signature; public String getWalletAddress() { return walletAddress; } public String getSignature() { return signature; } }
""",
    },
    "js": {
        "package.json": '{"name":"dapp","dependencies":{"express":"4.19.0","ethers":"6.0.0","jsonwebtoken":"9.0.0","siwe":"2.0.0"}}',
        "src/auth.js": """const express = require('express');
const { ethers } = require('ethers');
const jwt = require('jsonwebtoken');
const { SiweMessage } = require('siwe');
const app = express();
app.use(express.json());

app.post('/bad/auth/wallet', async (req, res) => {
  const { address } = req.body;
  let user = await User.findOne({ walletAddress: address.toLowerCase() });
  if (!user) user = await User.create({ walletAddress: address.toLowerCase() });
  const token = jwt.sign({ id: user.id, address }, process.env.JWT_SECRET);  //= noproof
  res.json({ token });
});
app.post('/ok/auth/wallet', async (req, res) => {
  const { address, signature } = req.body;
  const user = await User.findOne({ walletAddress: address.toLowerCase() });
  const recovered = ethers.verifyMessage(`Login nonce: ${user.nonce}`, signature);
  if (recovered.toLowerCase() !== address.toLowerCase()) return res.status(401).end();
  user.nonce = crypto.randomUUID();
  await user.save();
  res.json({ token: jwt.sign({ id: user.id }, process.env.JWT_SECRET) });
});
app.post('/bad/auth/signer', async (req, res) => {
  const { address, signature, nonce } = req.body;
  const signer = ethers.verifyMessage('login ' + nonce, signature);  //= signer
  if (!signer) return res.status(401).end();
  const user = await User.findOne({ walletAddress: address });
  res.json({ token: jwt.sign({ id: user.id }, process.env.JWT_SECRET) });
});
app.post('/bad/auth/replay', async (req, res) => {
  const { address, message, signature } = req.body;
  const who = ethers.verifyMessage(message, signature);  //= replay
  if (who.toLowerCase() !== address.toLowerCase()) return res.status(401).end();
  res.json({ token: jwt.sign({ address }, process.env.JWT_SECRET) });
});
app.post('/ok/auth/siwe', async (req, res) => {
  const msg = new SiweMessage(req.body.message);
  const out = await msg.verify({ signature: req.body.signature, nonce: req.session.nonce });
  req.session.address = out.data.address;
  res.json({ ok: true });
});
// 배송지 주소: 지갑이 아니다
app.post('/ok/profile/address', async (req, res) => {
  await User.updateOne({ id: req.user.id }, { shippingAddress: req.body.address });
  res.json({ ok: true });
});
""",
        "src/deposit.js": """const { ethers } = require('ethers');
const router = require('express').Router();
const provider = new ethers.JsonRpcProvider(process.env.RPC);
const hot = new ethers.Wallet(process.env.PRIVATE_KEY, provider);

router.post('/bad/deposit', async (req, res) => {
  const { txHash, amount } = req.body;
  const receipt = await provider.getTransactionReceipt(txHash);  //= deposit
  if (!receipt || receipt.status !== 1) return res.status(400).end();
  const user = await User.findById(req.user.id);
  user.balance += Number(amount);  //= sign
  await user.save();
  res.json({ balance: user.balance });
});
router.post('/ok/deposit', async (req, res) => {
  const { txHash } = req.body;
  if (await Deposit.findOne({ txHash })) return res.status(409).end();
  const tx = await provider.getTransaction(txHash);
  const receipt = await provider.getTransactionReceipt(txHash);
  if (receipt.status !== 1 || tx.to.toLowerCase() !== TREASURY) return res.status(400).end();
  const user = await User.findById(req.user.id);
  user.balance += Number(ethers.formatEther(tx.value));
  await Deposit.create({ txHash });
  await user.save();
  res.json({ balance: user.balance });
});
router.post('/bad/sign', async (req, res) => {
  const signature = await hot.signMessage(req.body.message);  //= oracle
  res.json({ signature });
});
router.post('/bad/withdraw', async (req, res) => {
  const { to, amount } = req.body;
  const tx = await hot.sendTransaction({ to, value: ethers.parseEther(amount) });  //= oracle
  res.json({ hash: tx.hash });
});
router.post('/ok/withdraw', async (req, res) => {
  const { to, amount } = req.body;
  const user = await User.findById(req.user.id);
  if (Number(amount) <= 0 || user.balance < Number(amount)) return res.status(400).end();
  user.balance -= Number(amount);
  await user.save();
  const tx = await hot.sendTransaction({ to, value: ethers.parseEther(amount) });
  res.json({ hash: tx.hash });
});
router.get('/bad/wallet/new', async (req, res) => {
  const w = ethers.Wallet.createRandom();
  res.json({ address: w.address, privateKey: w.privateKey });  //= leakkey
});
router.get('/ok/wallet/new', async (req, res) => {
  const w = ethers.Wallet.createRandom();
  await Keys.create({ address: w.address, encryptedKey: await w.encrypt(process.env.PASS) });
  res.json({ address: w.address });
});
function badKey() {
  const privateKey = ethers.keccak256(ethers.toUtf8Bytes(String(Math.random())));  //= weakkey
  console.log('new key', privateKey);  //= leakkey
  return new ethers.Wallet(privateKey);
}
function badSwap(router2, amountIn, path, to) {
  return router2.swapExactTokensForTokens(amountIn, 0, path, to, Math.floor(Date.now() / 1000) + 60);  //= slip
}
function okSwap(router2, amountIn, minOut, path, to) {
  return router2.swapExactTokensForTokens(amountIn, minOut, path, to, Math.floor(Date.now() / 1000) + 60);
}
const OWNER_PRIVATE_KEY = '0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63';  //= hardkey
const DEV_PRIVATE_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const mnemonic = 'ribbon velvet orbit canyon lemon pistol gravity hidden salmon tunnel awful puzzle';  //= hardkey
module.exports = router;
""",
    },
    "py": {
        "app/main.py": """import random
from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi import FastAPI, Request
from web3 import Web3

app = FastAPI()
w3 = Web3(Web3.HTTPProvider("http://node"))


@app.post("/bad/login")
async def bad_login(request: Request):
    data = await request.json()
    wallet = data["wallet_address"]
    user = get_or_create(wallet)
    return {"access_token": create_access_token({"sub": user.id})}  #= noproof


@app.post("/ok/login")
async def ok_login(request: Request):
    data = await request.json()
    nonce = pop_nonce(data["wallet_address"])
    who = Account.recover_message(encode_defunct(text=f"login {nonce}"), signature=data["signature"])
    if who.lower() != data["wallet_address"].lower():
        raise HTTPException(401)
    return {"access_token": create_access_token({"sub": who})}


@app.post("/bad/topup")
async def bad_topup(request: Request):
    data = await request.json()
    tx = w3.eth.get_transaction(data["tx_hash"])  #= deposit
    user = get_user(request)
    user.balance += tx["value"]
    db.commit()
    return {"ok": True}


def new_wallet():
    private_key = hex(random.getrandbits(256))  #= weakkey
    return Account.from_key(private_key)
""",
        "requirements.txt": """fastapi
web3
""",
    },
    "lib": {
        "go/creem.go": """package pay

import (
	"crypto/hmac"
	"net/http"
)

func verifyCreemSignature(payload string, signature string, secret string) bool {
	if secret == "" {
		if setting.CreemTestMode {
			return true
		}
		return false
	}
	return hmac.Equal([]byte(signature), []byte(sign(payload, secret)))
}

func verifyOpenSignature(payload string, signature string, secret string) bool {
	if secret == "" {  //= skip
		return true
	}
	return hmac.Equal([]byte(signature), []byte(sign(payload, secret)))
}

func Hook(w http.ResponseWriter, r *http.Request) {
	if !verifyCreemSignature(r.FormValue("p"), r.Header.Get("X-Signature"), secretOf()) || !verifyOpenSignature(r.FormValue("p"), r.Header.Get("X-Signature"), secretOf()) {
		return
	}
	markPaid(r.FormValue("order"))
}

func main() { http.HandleFunc("/hook", Hook) }
""",
        "go.mod": """module x
go 1.22
""",
        "requirements.txt": 'eth-account',
        "src/a.py": """from eth_account import Account


class ChargeIntent:
    def _cosign(self, sender_hash, sender_sig, sender_addr_bytes):
        from eth_account import Account

        try:
            recovered_address = Account._recover_hash(sender_hash, signature=sender_sig)
        except Exception as err:
            raise VerificationError("Invalid sender signature") from err
        envelope_address = "0x" + sender_addr_bytes.hex()

        if recovered_address.lower() != envelope_address.lower():
            raise VerificationError("Sender address does not match recovered signer")
        return self.make(sender_address=as_address(recovered_address))


def login(message, signature, address):
    who = Account.recover_message(message, signature=signature)  #= signer
    return create_session(address)
""",
    },
}
# 지갑 서명으로 본인을 확인하거나, 무엇이 빠졌는지 지갑 규칙이 이미 적은 로그인 주소
LOGIN = {("js", "/ok/auth/wallet"), ("js", "/bad/auth/wallet"), ("js", "/bad/auth/signer"), ("js", "/bad/auth/replay"), ("go", "/ok/login"), ("go", "/bad/login"), ("java", "/auth/ok/wallet"), ("java", "/auth/bad/wallet"), ("py", "/ok/login"), ("py", "/bad/login")}
MARK = re.compile(r"  (?://|#)= ([a-z,]+)$")


SRC["app"] = {
    # 앱: 암호로 감싸는 보관소를 밖에서 받아 쓰는 클래스와, 그냥 보관소에 적는 클래스
    "settings.gradle": "include ':app'\n",
    "app/src/main/java/a/safe/KeyManager.kt": """package a.safe

import android.content.SharedPreferences
import org.web3j.crypto.Credentials

class KeyManager(private val prefs: SharedPreferences) {
    fun keep(wallet: Credentials) {
        val privateKey = wallet.ecKeyPair.privateKey.toString(16)
        prefs.edit().putString("wallet_key", privateKey).apply()
    }
}
""",
    "app/src/main/java/a/safe/Stamper.kt": """package a.safe

import androidx.security.crypto.EncryptedSharedPreferences

class Stamper(context: Context) {
    private val keys = KeyManager(EncryptedSharedPreferences.create(context, "s", masterKey(context), EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV, EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM))
}
""",
    "app/src/main/java/a/plain/PlainKeys.kt": """package a.plain

import android.content.Context
import android.content.SharedPreferences
import org.web3j.crypto.Credentials

class PlainKeys(context: Context) {
    private val prefs: SharedPreferences = context.getSharedPreferences("wallet", Context.MODE_PRIVATE)
    fun keep(wallet: Credentials) {
        val privateKey = wallet.ecKeyPair.privateKey.toString(16)
        prefs.edit().putString("wallet_key", privateKey).apply()  //= leakkey
    }
}
""",
}
SRC["cobra"] = {
    # 명령을 친 사람에게 보여 주는 것과 로그에 남기는 것
    "go.mod": "module keys\n\ngo 1.21\n\nrequire (\n\tgithub.com/cosmos/go-bip39 v1.0.0\n\tgithub.com/spf13/cobra v1.8.0\n)\n",
    "client/keys/mnemonic.go": """package keys

import (
	"log"

	"github.com/cosmos/go-bip39"
	"github.com/spf13/cobra"
)

func MnemonicKeyCommand() *cobra.Command {
	return &cobra.Command{
		Use: "mnemonic",
		RunE: func(cmd *cobra.Command, args []string) error {
			seed, _ := bip39.NewEntropy(256)
			mnemonic, err := bip39.NewMnemonic(seed)
			if err != nil {
				return err
			}
			cmd.Println(mnemonic)
			return nil
		},
	}
}

func Rotate(seed []byte) string {
	mnemonic, _ := bip39.NewMnemonic(seed)
	log.Println("rotated", mnemonic)  //= leakkey
	return mnemonic
}
""",
}


def main() -> int:
    td, want = tmpdir.make("ca_wallet_"), set()
    for repo, files in SRC.items():
        for rel, text in files.items():
            p, lines = td / "src" / repo / rel, []
            for n, line in enumerate(text.split("\n"), 1):
                if m := MARK.search(line):
                    want |= {(repo, rel, n, rule) for rule in m[1].split(",")}
                    line = line[:m.start()]                  # 표시는 떼고 적는다: 표시의 낱말이 판정에 끼지 않게
                lines.append(line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8"))
    pays = [c for c in rows if c["type"] == "PAY"]
    got = {(c["repo"], c["file"], c["line"], c["facts"]["rule"]) for c in pays}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    bad += [f"두 번 나옴 {k}" for k in sorted(got) if sum((c["repo"], c["file"], c["line"], c["facts"]["rule"]) == k for c in pays) > 1]
    bad += [f"같은 까닭의 후보가 또 나옴 {c['type']} {c['repo']} {c['entry']['path']}" for c in rows if c["type"] == "AUTHZ" and (c["repo"], c["entry"].get("path")) in LOGIN]
    print("\n".join(bad))
    print(f"지갑 표본 {len(SRC)}개: 규칙이 나와야 할 자리 {len(want)}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
