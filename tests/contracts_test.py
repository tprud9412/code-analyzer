"""스마트 컨트랙트(솔리디티) 규칙이 틀린 계약에서만 나오는가 (analyzer/code/contracts.py, solread.py).

표본의 줄 끝에 적은 `//= 규칙` 자리에서만 후보가 나와야 한다. 이름이 Good 으로 시작하는 계약은 같은 일을 바르게 한 짝이다.
한 줄에 걸린 여러 규칙은 후보 하나로 묶고 facts.rules 에 모두 적는다.
표본은 이 시험을 위해 지어낸 것이다 (공개 세트의 코드가 아니다).

  python tests/contracts_test.py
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
    "foundry.toml": "[profile.default]\nsrc = \"contracts\"\n",
    "contracts/Luck.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVRF { function request() external returns (uint256); }

contract BadLottery {
    address[] public players;

    function enter() external payable { require(msg.value == 1 ether); players.push(msg.sender); }

    function draw() external {
        uint256 pick = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % players.length;  //= random
        payable(players[pick]).transfer(address(this).balance);
    }
}

contract GoodLottery {
    address[] public players;
    IVRF vrf;
    address coordinator;

    function enter() external payable { require(msg.value == 1 ether); players.push(msg.sender); }
    function draw() external { vrf.request(); }

    function fulfill(uint256 seed) external {
        require(msg.sender == coordinator, "no");
        uint256 pick = seed % players.length;
        payable(players[pick]).transfer(address(this).balance);
    }
}
""",
    "contracts/Misc.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BadMisc {
    struct Stake { uint256 amount; bool claimed; }
    mapping(address => Stake) stakes;
    mapping(address => uint256) balances;
    address[] investors;
    address signer;
    string private password;  //= private

    function run(address lib, bytes calldata data) external { lib.delegatecall(data); }  //= delegate
    function exec(address to, bytes calldata data) external { (bool ok, ) = to.call(data); require(ok); }  //= anycall

    function buyMany(uint256 n) external payable {
        for (uint256 i = 0; i < n; i++) { require(msg.value >= 1 ether); balances[msg.sender] += 1; }  //= msgvalue
    }

    function join() external payable { investors.push(msg.sender); }

    function share() external {
        for (uint256 i = 0; i < investors.length; i++) { payable(investors[i]).transfer(1 ether); }  //= stuck
    }

    function finish() external {
        require(address(this).balance == 7 ether);  //= strict
        payable(investors[0]).transfer(7 ether);
    }

    function claim() external {
        Stake memory s = stakes[msg.sender];
        require(!s.claimed);
        s.claimed = true;  //= copy
        payable(msg.sender).transfer(s.amount);
    }

    function move(address to, uint256 n) external {
        uint256 mine = balances[msg.sender];
        uint256 theirs = balances[to];
        require(mine >= n);
        balances[msg.sender] = mine - n;
        balances[to] = theirs + n;  //= selfsend
    }
}

contract GoodMisc {
    struct Stake { uint256 amount; bool claimed; }
    mapping(address => Stake) stakes;
    mapping(address => uint256) balances;
    mapping(address => uint256) owed;
    address immutable lib;

    constructor(address l) { lib = l; }

    function claim() external {
        Stake storage s = stakes[msg.sender];
        require(!s.claimed);
        s.claimed = true;
        payable(msg.sender).transfer(s.amount);
    }

    function take() external { uint256 n = owed[msg.sender]; owed[msg.sender] = 0; payable(msg.sender).transfer(n); }

    function move(address to, uint256 n) external {
        require(balances[msg.sender] >= n);
        balances[msg.sender] -= n;
        balances[to] += n;
    }
}
""",
    "contracts/More.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract BadMore is ERC20 {
    IERC20 public asset;
    mapping(address => bool) guardians;
    bytes32 answer;

    constructor(IERC20 a) ERC20("S", "S") { asset = a; }

    function deposit(uint256 amount) external returns (uint256 shares) {
        uint256 total = totalSupply();
        shares = total == 0 ? amount : amount * total / asset.balanceOf(address(this));  //= firstin
        require(asset.transferFrom(msg.sender, address(this), amount));
        _mint(msg.sender, shares);
    }

    function release(bytes32 h, bytes[] calldata sigs, address to, uint256 n) external {
        for (uint256 i = 0; i < sigs.length; i++) { require(guardians[recoverOne(h, sigs[i])], "sig"); }  //= nolen
        require(asset.transfer(to, n));
    }

    function recoverOne(bytes32 h, bytes calldata s) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode(h, s)))));
    }

    function solve(string calldata word) external {
        require(keccak256(bytes(word)) == answer, "no");  //= front
        payable(msg.sender).transfer(1 ether);
    }

    function key(string calldata a, string calldata b) external pure returns (bytes32) { return keccak256(abi.encodePacked(a, b)); }  //= packed
    function burnFrom(address who, uint256 n) external { _burn(who, n); }  //= owner
    function allow(address to, uint256 n) external { asset.approve(to, n); }  //= owner
}

contract GoodMore is ERC20 {
    IERC20 public asset;
    mapping(address => bool) guardians;
    uint256 threshold;

    constructor(IERC20 a, uint256 t) ERC20("S", "S") { asset = a; threshold = t; }

    function deposit(uint256 amount) external returns (uint256 shares) {
        uint256 total = totalSupply();
        shares = amount * (total + 1000) / (asset.balanceOf(address(this)) + 1);
        require(asset.transferFrom(msg.sender, address(this), amount));
        _mint(msg.sender, shares);
    }

    function release(bytes32 h, bytes[] calldata sigs, address to, uint256 n) external {
        require(sigs.length >= threshold && threshold > 0, "few");
        for (uint256 i = 0; i < sigs.length; i++) { require(guardians[recoverOne(h, sigs[i])], "sig"); }
        require(asset.transfer(to, n));
    }

    function recoverOne(bytes32 h, bytes calldata s) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode(h, s)))));
    }

    function key(string calldata a, string calldata b) external pure returns (bytes32) { return keccak256(abi.encode(a, b)); }
    function burn(uint256 n) external { _burn(msg.sender, n); }
}
""",
    "contracts/Old.sol": """pragma solidity ^0.4.24;

contract OldWallet {
    address owner;
    mapping(address => uint) balances;

    function oldWallet() public { owner = msg.sender; }  //= owner

    function transfer(address to, uint value) public {
        require(balances[msg.sender] - value >= 0);  //= overflow
        balances[msg.sender] -= value;
        balances[to] += value;
    }

    function refund(uint amount) public {
        if (balances[msg.sender] >= amount) {
            balances[msg.sender] -= amount;
            msg.sender.send(amount);  //= unsent
        }
    }
}

contract OldAirdrop {
    mapping(address => uint) balances;
    uint answer;

    constructor() public { answer = uint(keccak256(abi.encodePacked(blockhash(block.number - 1), now))); }  //= random

    function many(address[] to, uint value) public {
        uint sum = to.length * value;  //= overflow
        require(value > 0 && balances[msg.sender] >= sum);
        balances[msg.sender] -= sum;
        for (uint i = 0; i < to.length; i++) balances[to[i]] += value;
    }
}

contract GoodAirdrop {
    mapping(address => uint) balances;
    bytes32 genesis;

    constructor() public { genesis = blockhash(block.number - 1); }

    function many(address[] to, uint value) public {
        uint sum = to.length * value;
        require(value > 0 && sum / value == to.length && balances[msg.sender] >= sum);
        balances[msg.sender] -= sum;
    }

    function some(uint count) public payable {
        require(count <= 20);
        uint cost = count * 1 ether;
        require(msg.value == cost);
    }
}

library SafeMath {
    function sub(uint a, uint b) internal pure returns (uint) { require(b <= a); return a - b; }
    function add(uint a, uint b) internal pure returns (uint c) { c = a + b; require(c >= a); }
}

contract OldGood {
    using SafeMath for uint;
    address owner;
    mapping(address => uint) balances;

    constructor() public { owner = msg.sender; }

    function transfer(address to, uint value) public {
        balances[msg.sender] = balances[msg.sender].sub(value);
        balances[to] = balances[to].add(value);
    }

    function refund(uint amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        require(msg.sender.send(amount));
    }
}
""",
    "contracts/Owned.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract BadToken is ERC20 {
    address public owner;
    address public treasury;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    constructor() ERC20("Bad", "BAD") { owner = msg.sender; }

    function setOwner(address next) external { owner = next; }  //= owner
    function mint(address to, uint256 amount) external { _mint(to, amount); }  //= owner
    function close() external { selfdestruct(payable(msg.sender)); }  //= owner
    function sweep() external { payable(msg.sender).transfer(address(this).balance); }  //= owner
    function setTreasury(address next) external onlyOwner { treasury = next; }
    function pay(address payable to, uint256 amount) external {
        require(tx.origin == owner, "no");  //= origin
        to.transfer(amount);
    }
}

contract GoodToken is ERC20 {
    address public owner;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    constructor() ERC20("Good", "GOOD") { owner = msg.sender; }

    function setOwner(address next) external onlyOwner { owner = next; }
    function mint(address to, uint256 amount) external onlyOwner { _mint(to, amount); }
    function buy() external payable { _mint(msg.sender, msg.value * 100); }
    function burn(uint256 amount) external { _burn(msg.sender, amount); }
    function sweep() external { require(msg.sender == owner, "no"); payable(owner).transfer(address(this).balance); }
}
""",
    "contracts/Setup.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

contract BadSetup is UUPSUpgradeable {
    address public owner;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    function initialize(address first) external { owner = first; }  //= init
    function setFee(uint256 fee) external onlyOwner { }
    function _authorizeUpgrade(address) internal override {}  //= init
}

contract GoodSetup is Initializable, UUPSUpgradeable {
    address public owner;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    constructor() { _disableInitializers(); }

    function initialize(address first) external initializer { owner = first; }
    function _authorizeUpgrade(address) internal override onlyOwner {}
}
""",
    "contracts/Sig.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract BadClaim {
    address public signer;
    mapping(address => uint256) public paid;

    constructor(address s) { signer = s; }

    function claim(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 h = keccak256(abi.encode(msg.sender, amount));
        require(ecrecover(h, v, r, s) == signer, "sig");  //= sigreplay
        paid[msg.sender] += amount;
        payable(msg.sender).transfer(amount);
    }
}

contract GoodClaim {
    using ECDSA for bytes32;
    address public immutable signer;
    mapping(address => uint256) public nonces;

    constructor(address s) { signer = s; }

    function claim(uint256 amount, bytes calldata sig) external {
        bytes32 h = keccak256(abi.encode(address(this), block.chainid, msg.sender, amount, nonces[msg.sender]++));
        require(h.recover(sig) == signer, "sig");
        payable(msg.sender).transfer(amount);
    }
}
""",
    "contracts/Swap.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
interface IRouter { function swapExactTokensForTokens(uint256 a, uint256 b, address[] calldata path, address to, uint256 end) external returns (uint256[] memory); }
interface IERC20 { function transfer(address to, uint256 n) external returns (bool); function transferFrom(address from, address to, uint256 n) external returns (bool); }

contract BadLending {
    IPair pair;
    IFeed feed;
    IRouter router;
    address pool;

    function price() public view returns (uint256) {
        (uint112 a, uint112 b, ) = pair.getReserves();  //= price
        return uint256(b) * 1e18 / a;
    }

    function feedPrice() public view returns (int256) {
        (, int256 answer, , , ) = feed.latestRoundData();  //= stale
        return answer;
    }

    function swap(uint256 n, address[] calldata path) external {
        router.swapExactTokensForTokens(n, 0, path, address(this), block.timestamp);  //= slip
    }

    function uniswapV2Call(address, uint256 amount, uint256, bytes calldata data) external {  //= callback
        IERC20 token = IERC20(abi.decode(data, (address)));
        token.transfer(pool, amount);  //= unsent
    }

    function pull(IERC20 token, address from, uint256 n) external {
        require(token.transferFrom(from, address(this), n));  //= fromany
    }
}

contract GoodLending {
    IFeed feed;
    IRouter router;
    address pair;

    function feedPrice() public view returns (int256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        require(answer > 0 && block.timestamp - updatedAt < 1 hours, "old");
        return answer;
    }

    function swap(uint256 n, uint256 least, address[] calldata path) external {
        router.swapExactTokensForTokens(n, least, path, address(this), block.timestamp);
    }

    function uniswapV2Call(address sender, uint256 amount, uint256, bytes calldata data) external {
        require(msg.sender == pair && sender == address(this), "no");
        IERC20(abi.decode(data, (address))).transfer(pair, amount);
    }

    function pull(IERC20 token, uint256 n) external { require(token.transferFrom(msg.sender, address(this), n)); }
}
""",
    "contracts/Older.sol": """pragma solidity ^0.4.24;

contract OldBook {
    struct Entry { address who; uint amount; }
    address owner;
    mapping(address => uint) balances;
    mapping(address => mapping(address => uint)) allowance;
    Entry[] entries;

    constructor() public { owner = msg.sender; }

    function note(uint amount) public {
        Entry e;
        e.who = msg.sender;  //= pointer
        e.amount = amount;
        entries.push(e);
    }

    function _move(address to, uint value) internal {
        balances[msg.sender] -= value;  //= overflow
        balances[to] += value;
    }

    function transferFrom(address from, address to, uint value) public {
        require(balances[from] >= value);
        require(allowance[from][msg.sender] >= value);
        allowance[from][msg.sender] -= value;
        _move(to, value);
    }
}

contract GoodOldBook {
    struct Entry { address who; uint amount; }
    address owner;
    uint totalSupply;
    mapping(address => uint) balances;
    Entry[] entries;

    constructor() public { owner = msg.sender; }

    function note(uint amount) public {
        Entry memory e;
        e.who = msg.sender;
        e.amount = amount;
        entries.push(e);
    }

    function _move(address from, address to, uint value) internal {
        balances[from] -= value;
        balances[to] += value;
    }

    function transfer(address to, uint value) public {
        require(balances[msg.sender] >= value);
        _move(msg.sender, to, value);
    }

    function burn(uint value) public {
        require(balances[msg.sender] >= value);
        balances[msg.sender] -= value;
        totalSupply -= value;
    }
}
""",
    "contracts/Slots.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC721/extensions/ERC721Enumerable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Shelf {
    address public guest;
    function visit(address who) external { guest = who; }
}

contract BadShell {
    address public logic;
    constructor(address l) { logic = l; }
    function open(address who) external {
        (bool ok, ) = logic.delegatecall(abi.encodeWithSignature("visit(address)", who));  //= delegate
        require(ok);
    }
}

contract GoodShell {
    address public guest;
    address public logic;
    constructor(address l) { logic = l; }
    function open(address who) external {
        (bool ok, ) = logic.delegatecall(abi.encodeWithSignature("visit(address)", who));
        require(ok);
    }
}

contract BadDrop is ERC721Enumerable {
    uint256 public constant MAX = 10;
    struct Round { uint256 id; mapping(address => bool) joined; }
    mapping(uint256 => Round) rounds;
    constructor() ERC721("Drop", "D") {}

    function mint(uint256 amount) external {
        require(balanceOf(msg.sender) + amount <= MAX, "max");
        for (uint256 i = 0; i < amount; i++) { _safeMint(msg.sender, totalSupply()); }  //= reenter
    }

    function join(uint256 id) external { rounds[id].joined[msg.sender] = true; }
    function drop(uint256 id) external { delete rounds[id]; }  //= leftover
}

contract GoodDrop is ERC721Enumerable, ReentrancyGuard {
    uint256 public constant MAX = 10;
    struct Round { uint256 id; uint256 count; }
    mapping(uint256 => Round) rounds;
    constructor() ERC721("Drop", "D") {}

    function mint(uint256 amount) external nonReentrant {
        require(balanceOf(msg.sender) + amount <= MAX, "max");
        for (uint256 i = 0; i < amount; i++) { _safeMint(msg.sender, totalSupply()); }
    }

    function drop(uint256 id) external { delete rounds[id]; }
}
""",
    "contracts/Vault.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract BadVault {
    mapping(address => uint256) public balances;

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "low");
        (bool ok, ) = msg.sender.call{value: amount}("");  //= reenter
        require(ok, "send");
        balances[msg.sender] -= amount;
    }
}

contract GoodVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "low");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send");
    }

    function withdrawLocked(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "low");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send");
        balances[msg.sender] -= amount;
    }
}
""",
}
MARK = re.compile(r"  //= ([a-z,]+)$")


def main() -> int:
    td, want = tmpdir.make("ca_contracts_"), set()
    for rel, text in SRC.items():
        p, lines = td / "src" / "dex" / rel, []
        for n, line in enumerate(text.split("\n"), 1):
            if m := MARK.search(line):
                want |= {(rel, n, rule) for rule in m[1].split(",")}
                line = line[:m.start()]                      # 표시는 떼고 적는다
            lines.append(line)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = [c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c["type"] == "CONTRACT"]
    got = {(c["file"], c["line"], c["facts"]["rule"]) for c in rows}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    bad += [f"같은 줄이 두 번 나옴 {k}" for k in sorted({(c["file"], c["line"]) for c in rows}) if sum((c["file"], c["line"]) == k for c in rows) > 1]
    bad += [f"바르게 한 계약에서 나옴 {c['fn']}" for c in rows if (c["facts"].get("contract") or "").startswith("Good") or c["facts"].get("contract") == "OldGood"]
    bad += [f"볼 코드가 없음 {c['file']}:{c['line']}" for c in rows if not c["evidence"] or not c["evidence"][0]["code"].strip()]
    joined = next((c["facts"]["rules"] for c in rows if c["fn"] == "BadMisc.run"), [])
    if joined != ["delegate", "unsent"]:
        bad.append(f"한 줄의 두 규칙을 묶지 않음 {joined}")
    print("\n".join(bad))
    print(f"컨트랙트 표본 {len(SRC) - 1}개 파일: 규칙이 나와야 할 자리 {len(want)}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
