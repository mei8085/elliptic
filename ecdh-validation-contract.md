# ECDH 公钥校验与派生契约

库版本：`elliptic@6.6.1`（commit `9b77436`，工作区干净，`task/540` 与 `fb2/snapshot/540` 内容一致）
分析范围：`lib/elliptic/{ec,curves,curve,utils}.js`、`lib/elliptic/ec/key.js`、`lib/elliptic/eddsa/*`
验证方式：逐文件阅读源码 + 运行时探针复现（结论均标注了源码行号；运行时结论均为本地实测）。基线 `test/ecdh-test.js` 与 `test/api-test.js` 6 项全部通过。

---

## 0. 结论摘要

> **公钥“校验成功”与“派生成功”在本库中是两件相互独立的事。** 能通过导入/`validate()` 的点，未必属于该曲线的素数阶子群；能通过 `derive()` 的点，也只保证“落在某条曲线上”，并不保证落在**调用方所使用的**那条曲线上、属于其子群、或使共享秘密具有熵。两者之间存在多处代码级缺口。

- **库会主动拒绝的**：完全不在曲线上的点（`derive()` 内的 `pub.validate()`，`ec/key.js:103`）；压缩编码中 x 无平方根的点（`decodePoint → pointFromX` 抛 `invalid point`，`short.js:194`）。
- **完全依赖调用方的**：用同一 `ec`/同一曲线导入对端公钥（避免跨曲线 `KeyPair` 混用）；在 `derive()` 前显式调用 `kp.validate()` 并检查 `{result:true}`；**对派生结果做非零/非全零检查**（库不会替你做，不做则小群攻击可泄漏私钥低位）；自建私钥时约束范围 `[1,n-1]`。
- **源码不足以证实的**：非压缩编码（`0x04`/`0x06`/`0x07`）导入时**不做**在曲线上检查（源码明确无检查，安全性完全取决于后续是否 `validate/derive`）；Montgomery 任意字节导入不校验长度/规范表示；`derive()` 不检查派生结果、也不做子群归一化；`derive()`/`validate()` 的拒绝发生在**非常数时间**（源码从未承诺抗侧信道）。

**最低可行安全组合（推荐）**：
`ec.genKeyPair()`（或 `ec.keyFromPrivate(自己范围内的标量)`）取私钥；对端公钥 **必须与同一 `ec` 实例、同一命名曲线一致地导入**，并依次执行 `kp = ec.keyFromPublic(pub, enc)` → `kp.validate()` 必须为 `{result:true}` → 仅对通过者调用 `derive()` → **检查派生结果非 0 且非空/非全零**。若协议双方可控，最好连 `validate()` 都不要依赖，直接使用带绑定校验的封装（见第 6 节建议）。

---

## 1. 各入口先导入什么、承诺什么

先厘清“哪个曲线字段被用于校验”。关键事实：**点对象自带对 `curve` 的引用（`BasePoint` 构造器，`curve/base.js:255-259`）**，因此 `point.validate()` 永远用**点自己所属的曲线**做校验（`curve/base.js:266-268` 的 `this.curve.validate(this)`），而不是调用方 `ec` 的曲线。这是理解全部歧义的锚点。

### 1.1 `EC.prototype.keyFromPublic(pub, enc)` → `KeyPair.fromPublic`（`ec/index.js:51-53`，`ec/key.js:20-28`）

- 若 `pub` 已是 `KeyPair`：**原样返回同一个对象**（`ec/key.js:21`：`if (pub instanceof KeyPair) return pub;`）。此时 `ec` 参数**与曲线归属完全无关**——传入的 `KeyPair` 可能来自另一条曲线（实测：`sec.keyFromPublic(edKeyPair) === edKeyPair`）。源码在这一步**不承诺任何曲线绑定**。
- 否则构造 `new KeyPair(ec, {pub, pubEnc})`，经 `_importPublic`（`ec/key.js:84-99`）：
  - `{x,y}` 对象：仅按 `this.ec.curve.type` 做**字段存在性**断言（`mont` 需 `x`，`short/edwards` 需 `x` 与 `y`；`ec/key.js:89-95`），然后 `this.ec.curve.point(x, y)`。**不检查点在不在曲线上**。
  - 字节/hex：`this.ec.curve.decodePoint(key, enc)`。**这里使用了 `ec` 的曲线**逐类别解码；这是唯一真正“把点绑定到 `ec` 曲线”的地方。
- **承诺**：仅“能构造出点对象”与“坐标字段齐全”。**不承诺**点在曲线上、属于素数阶子群、或与调用方 `ec` 一致（对象路径除外，见下）。
- 风险点：`{x:0}`、`{x:5}` 等**数值型**坐标以 falsy 判断（`if (key.x || key.y)`）会漏判（`ec/key.js:85`）。实测三种写法行为各不相同：`{x:0}`（数字）落回 `decodePoint`，`toArray({x:0})=[]`，`mont` 下得到 `x=0`（`z=1`）的点；`{x:'0'}`（字符串真值）走对象分支，`mont` 下 `point('0', undefined)` 实际得到 `z=0` 的 **Infinity** 点；`short` 下 `{x:0,y:0}`（数字）抛 `Unknown point format`。**结论：同一点用不同表示导入会落到不同的点对象，import 时务必统一用 hex 字符串或字节，且不要用数值 falsy 坐标。**

### 1.2 `BaseCurve.prototype.decodePoint(bytes, enc)`（`curve/base.js:270-292`；Montgomery 覆写 `mont.js:46-48`）

- **非压缩 / 混合 `0x04`/`0x06`/`0x07`**：先 `point(x,y)` 直接构造，**不验证是否在曲线上**（`curve/base.js:276-292`）。实测：`secp256k1` 导入 `04 || x=0x0e || y=0x10` 成功，`validate()` 返回 `{"result":false,"reason":"Public key is not a point"}`。这是源码的明确行为，不是推测。
- **压缩 `0x02`/`0x03`**：`pointFromX`（`short.js:187-204`）会解出 y 并**检查 `y² == x³+ax+b`**，失败抛 `invalid point`（`short.js:194-195`）。因此压缩格式**强制了点必须属于曲线**，注意这只是**曲线归属**，不是素数阶子群（对短 Weierstrass 且曲线阶为素数时两者等价，见 1.3 下方注）。
- **混合 `0x06`/`0x07`** 只额外断言 y 的奇偶位一致（`curve/base.js:278-281`），也不在曲线上检查。
- **Montgomery**（`mont.js:46-48`）**只取任意字节序列作为 x**，不限长度、不验证是否在曲线上、不检查规范表示（实测 31/33/64 字节均可导入，超出 `p` 的坐标被 `toRed` 自动归约）。`decodePoint` 对 Montgomery **不承诺任何几何合法性**。

### 1.3 `BasePoint.prototype.validate()` → `curve.validate(point)`（`curve/base.js:266-268`）

各曲线实现对“几何/子群合法”的承诺**强度不同**：

| 曲线类型 | `curve.validate` 做什么 | 承诺 | 源码 |
|---|---|---|---|
| `short` | 若 `inf` 直接 `true`；否则校验 `y² = x³+ax+b` | **仅曲线归属**。`inf` 被视为合法 | `short.js:206-216` |
| `edwards` | 若 `isInfinity()` 直接 `true`；否则规范化后校验 Edwards 方程 | **仅曲线归属**。无穷远点（`(0,±1)` 投影）视为合法；不检查子群 | `edwards.js:99-112` |
| `mont` | `normalize` 后求 `y² = x³+ax²+x` 的平方根，检查存在 | **仅“x 是某个曲线点的 x”**（即“在曲线上”，因 Montgomery 只用 x）。不检查子群；`normalize` 对 `z=0`（真无穷远）会 `redInvm(0)` 抛 `Assertion failed`（实测 `point(null,null)` 抛异常，而 `x=2` 也因非二次剩余抛 `Assertion failed`；`x=0`/`x=1` 返回 true） | `mont.js:21-28` |

结论：`validate()`（点级）**只承诺曲线归属，不承诺素数阶子群身份**。这是本报告的核心区分。

> 对 `short`，当曲线阶为素数（cofactor=1，如 `secp256k1`/`p256` 等 NIST 曲线），“曲线归属”**蕴含**“素数阶子群身份”（除无穷远点）。因此短 Weierstrass 上 `point.validate()` 意义最强；对 `ed25519`（cofactor=8）和 `curve25519`（cofactor=8，实测存在阶 8 点），曲线归属**不蕴含**子群身份。

### 1.4 `KeyPair.prototype.validate()`（`ec/key.js:40-51`）

**最强的一个入口**，它额外加了 Infinity 与“`n·P == O`”两项：
```js
if (pub.isInfinity()) return { result:false, reason:'Invalid public key' };
if (!pub.validate()) return { result:false, reason:'Public key is not a point' };
if (!pub.mul(this.ec.curve.n).isInfinity()) return { result:false, reason:'Public key * N != O' };
return { result:true, reason:null };
```
- **承诺**：非无穷远 + 在曲线上 + 属于 `ec.curve.n` 阶子群。
- **但**：它用的是 `this.ec.curve.n` 与 `pub.validate()`（点自身曲线）。当 `pub` 由本 `ec` 构造时两者一致，结论可靠；一旦 `pub` 是**另一 `ec`/另一曲线的 `KeyPair`**（`keyFromPublic(otherKeyPair)` 原样返回，见 1.1），该对象的 `.ec` 仍是**它原来的 ec**，调用方传入的 `ec` 被**静默忽略**。因此 `validate().result===true` 只说明“该点在它自己那条曲线的 n 阶子群里”，**不代表它属于你传入的 `ec` 的那条曲线**。实测 `sec.keyFromPublic(edKeyPair).validate()` 返回 `result:true`，但它 `.ec.curve.type` 仍是 `edwards`——这与调用方的 `secp256k1` 无关。
- **`n·P == O` 检查本身有两个已知弱点**：
  1. 它用**直线计时**的 `mul`（`short.js:422` 等），不是常数时间；源码从未承诺常数时间或抗侧信道（见第 5 节）。
  2. 对 **Montgomery**：`n·P == O` 在 `x` 坐标 X/Z 算术中可能给出误导性结果（低阶点的 X 或 Z 变成 0），实测 `curve25519` 的 `x=0`（`isInfinity()==false` 的 2-torsion 点）`n·P` 被判为 Infinity，从而 `validate()` 返回 `true`（见 3.2）。

### 1.5 `KeyPair.prototype.derive(pub)`（`ec/key.js:102-107`）

```js
if(!pub.validate()) { assert(pub.validate(), 'public point not validated'); }
return pub.mul(this.priv).getX();
```
- **唯一在派生路径上的库内拒绝**：`pub.validate()`（点级，用**点自己的曲线**）。注意：
  - 它**不接受 `KeyPair`** 作为 `pub`（需先 `.getPublic()`），实测 `derive(KeyPair)` 抛 `pub.mul is not a function`。
  - 它**不检查** `ec` 与点曲线一致（`pub.validate()` 用点自己的曲线）。
  - 它**只做点级校验**，即只承诺“在曲线上”，**不做** `n·P == O` 检查（这正是 `KeyPair.validate()` 强于 `derive()` 内部检查之处）。
  - 它**不检查派生结果**（可为 0 / 全零 / 低熵）。
  - 它对 `this.priv` **不做范围检查**：`_importPrivate` 只做 `umod(n)`（`ec/key.js:81`），`priv=0` 或 `priv=n`（归 0）时会进入退化分支并在 `mul` 内抛 `Cannot read properties of null`（实测，非有意错误码）。
  - 特别地，`pub` 是无穷远点/恒等元时，`pub.validate()` 返回 `true`（short/edwards/mont 都如此），随后 `mul(priv)` 返回无穷远或 0：实测 short 无穷远点 `derive` 抛 `Cannot read properties of null (reading 'fromRed')`，edwards/mont 无穷远点 `derive` 返回标量 `0`。也就是说 **`derive()` 自身对“无穷远 `pub`”没有清洁的拒绝**，要靠 `KeyPair.validate()` 或调用方检查结果。

### 1.6 `eddsa`（EdDSA）路径

与 ECDH 不同，`eddsa` 用于签名/验签，不提供 `derive`。`decodePoint`（`eddsa/index.js:100-109`）走 `pointFromY`，会校验曲线上（`edwards.js:71-97`），但同样**不检查子群**。`priv` 经 bleich 式 clamp（`eddsa/key.js:52-63`，清 bit0-2、清 bit255、置 bit254），这使 EdDSA 私钥匙空间落在 8 的倍数同余类，实际对 `n` 阶子群操作**规避了小群泄漏**（这也是为什么 EdDSA 与 ECDH 在本库中的安全含义截然不同）。**本报告不把 EdDSA 当作 ECDH，但明确它在两处“容易混淆的 API 形状”上会误导调用方（`ec('ed25519')` 与 `eddsa('ed25519')` 的密钥对象不可互换）。**

---

## 2. 入口承诺矩阵（核心表）

设 `P` 为对端点，`E` 为调用方 `EC` 实例（曲线为 `C_E`），`C_P` 为点自身所属曲线。

| 操作 | 检查“在 `C_P` 上” | 检查“在 `C_P` 素数阶子群” | 检查“`C_P == C_E`” | 检查“非无穷远” | 检查“派生结果” | 失败时行为 |
|---|---|---|---|---|---|---|
| `ec.keyFromPublic(hex, enc)` 压缩 `0x02/0x03` | ✅（`pointFromX`，`short.js:194`） | 对 short 间接（cofactor=1），对 mont/edwards **否** | ✅（用 `ec.curve` 解码） | ❌ | — | 抛 `invalid point` |
| `ec.keyFromPublic(hex, enc)` 非压缩 `0x04` | ❌（`base.js:283-292`） | ❌ | ✅ | ❌ | — | 静默接受 |
| `ec.keyFromPublic(hex, enc)` Montgomery | ❌（`mont.js:46`） | ❌ | ✅ | ❌ | — | 静默接受任意字节 |
| `ec.keyFromPublic({x,y}, enc)` | ❌（`key.js:95`） | ❌ | ✅（用 `ec.curve.point`） | ❌ | — | 只有字段缺失断言 |
| `ec.keyFromPublic(KeyPair)` | 依赖点自身 | 依赖点自身 | ❌（原样返回 `key.js:21`） | ❌ | — | 无检查 |
| `P.validate()`（点级） | ✅ | short:✅ / edwards:❌ / mont:❌ | ❌（用 `C_P`） | ❌（inf 返回 true） | — | 返回 bool |
| `kp.validate()`（KeyPair级） | ✅ | ✅（`n·P==O`，用 `kp.ec`，即构造该 KeyPair 的曲线） | ❌（`kp.ec` 可来自别的曲线，入参 `ec` 被忽略） | ✅ | — | 返回 `{result,reason}` |
| `kp.derive(P)` | ✅（`key.js:103`） | ❌ | ❌ | ❌ | ❌ | `assert` 抛错 |
| `kp.derive(P)` 对 `priv=0/n` | 会先过 validate | — | — | — | ❌ | 退化抛 `null` 引用 |
| README 三方用法 `P.mul(priv)` | ❌（完全不校验） | ❌ | ❌ | ❌ | ❌ | 静默计算 |

**读法**：只有“压缩 short 曲线”与 `kp.validate()` 列具备“子群身份”的实质承诺。但 `kp.validate()` 的承诺是相对**该 `KeyPair` 自己所属的曲线（`kp.ec`）**而言的——若调用方混入了来自另一曲线的 `KeyPair`，入参 `ec` 会被忽略，`result:true` 并不证明它属于你期望的曲线。

---

## 3. 已澄清的库行为（源码 + 实测，修正常见误解）

### 3.1 `derive()` **确实会**拒绝完全不在曲线上的点（这不是缺陷）

`test/ecdh-test.js:31-43` 的 twist 用例覆盖了 `secp256k1` `{x:14,y:16}` 被 `derive()` 拒绝。实测：`derive` 抛 `public point not validated`。这是**库已执行的拒绝**，应肯定。

### 3.2 `curve25519` 的 `x=0` / `x=1` 与 `n·P==O` 的边界（**重要、易被误读**）

`x=0` 是 `curve25519` 上明显的 2-torsion 点（满足 `y²=x³+ax²+x`），是**非身份**的 `isInfinity()==false` 的点，X/Z 坐标 `(0:1)`。但经 XZ 梯子 `mul` 后 `n·P` 得到 `z=0`，于是 `isInfinity()` 判为真、`KeyPair.validate()` 返回 `{"result":true}`（实测 `x0.KeyPair.validate = true`、`x0.pub.mul(n).isInfinity = true`）。而 `x=1`（4 阶点）则正确地 `validate()` 返回 false。**这说明 `n·P==O` 与 `isInfinity` 判定在 Montgomery 上并不能可靠地区分阶 2/4 与真正无穷远/子群身份**（`x=0` 的 `n·P` 为 Infinity 只能说明 `n` 是 `P` 的阶的倍数，而非 `P` 是身份元），并进而导致 `derive()` 返回 `0`。相关风险直接落入第 4 节的“全零/低熵秘密”。

### 3.3 `ed25519`（`ec` 路径）**不**执行子群检查（需与本库的 EdDSA 区分）

`new elliptic.ec('ed25519')` 的 `KeyPair.validate()` **会**做 `n·P==O`，因此能拒绝明显阶 2 点 `(0,-1)`（实测 `result:false,reason:"Public key * N != O"`）。但 `derive()`（`ec/key.js:102`）只调点级 `pub.validate()`，**不**调 `KeyPair.validate()`，因此同样对 `(0,-1)` **派生成功并返回 `0`**（实测 priv=9 → `0`）。本仓库源码中，`ec` 路径的 `derive()` **不做**子群归一化。

对更微妙的阶 4 点 `pointFromY(0)`：`curve.validate` 通过、`n·P != O`；但 `derive()` 依旧允许。由此得到的共享秘密仅依赖 `priv mod 4`（实测奇数私钥只有 2 个不同输出、`priv≡2 (mod 4)` 全为 `0`），即私钥的**低 2 位**决定秘密——这是对私钥的可测量泄漏。

### 3.4 非压缩 `0x04` / 混合 `0x06`、`0x07` **不做**在曲线上检查

见 1.2 及实测；`0x06`/`0x07` 仅校验 y 奇偶。若调用方在没有 `kp.validate()`/`derive()` 的情况下信任导入结果，等于是“盲导入”。

### 3.5 Montgomery 导入不校验、不规范

任意字节长度都能作为 x 导入（实测 31/33/64 字节均成功，且超 `p` 自动归约）。`decodePoint` 对 `mont` 甚至忽略长度分支。**源码不承诺规范表示/长度/在曲线上**。

### 3.6 私有标量范围

`_importPrivate` 仅 `umod(n)`（`ec/key.js:81`），不检查 `1 ≤ priv < n`。`priv=0`/`priv=n` 导致退化并在内部抛 `Cannot read properties of null`；`genKeyPair` 的正确区间为 `[1, n-1]`（`ec/index.js:69-78`，`ns2 = n-2`），实测 500 次无 0。**调用方自建私钥时必须自行约束范围**，源码不承诺。

### 3.7 跨曲线：`derive()` 完全不检查点与 `ec` 是否同曲线（**真正的缺口**）

`derive()`（`ec/key.js:102-103`）只调 `pub.validate()`，后者按**点自身的曲线**校验（`base.js:266-268`），**从不比较 `pub.curve` 与 `this.ec.curve`**。实测：把一个 edwards 点传给 `secp256k1` 的 `KeyPair.derive()`，`pub.validate()` 返回 true，派生**照常进行并返回一个 `secp256k1` 私钥 × edwards 点坐标的“结果”**（实测 `sec.keyFromPrivate(9).derive(edPoint)` 返回 `408a3f1a…`）。同理 `ec1.keyFromPublic(kpFromEc2)` 原样返回 `kpFromEc2`，其 `.ec` 仍是 ec2，`ec1` 被忽略。**跨曲线组合源码不承诺任何语义**；所得值既不是 edwards 上的共享秘密，也不是 secp256k1 上的共享秘密。这正是“派生成功 ≠ 有依据的共享秘密”的又一处直接证据，也说明**曲线归属必须由调用方自行绑定**。

### 3.8 `derive()` 传入已有 `EC` 的 `KeyPair` 而非点

`derive` 要求 `pub` 是 `Point`；传 `KeyPair` 抛 `pub.mul is not a function`。这与 1.5 的“唯一拒绝”是同一条限制，值得提醒调用方**先 `.getPublic()`**（README 的双方示例正是这么写的）。

---

## 4. 沿哪些公开调用组合才能得到“有依据的共享秘密”

### 4.1 有线协议 + 同曲线 + 短 Weierstrass（`secp256k1`/NIST P-curves）：可依赖的组合

```js
const ec = new EC('secp256k1');                 // 收发双方共享同一命名曲线
const mine = ec.genKeyPair();                    // 我方私钥（derive 的调用方）
const peer = ec.keyFromPublic(peerPubHex, 'hex'); // 对端公钥，0x02/03 压缩
if (!peer.validate().result) reject();           // 非无穷远 + 在曲线 + n*P==O
const Z = mine.derive(peer.getPublic());         // 仅对通过者派生
if (Z.isZero()) reject();                         // 结果检查（见 4.3）
```
- **有依据**：压缩解码在 `pointFromX` 强制曲线归属（`short.js:194`）；cofactor=1 下归属即子群；`peer.validate()` 再显式 `n·P==O` 并以 `pub.isInfinity()` 拒绝无穷远。
- **但**：`peer.validate()` 的 `n·P` 非常数时间，源码不承诺侧信道安全；Z 的零点检查库不做（`derive` 对无穷远 `pub` 反应不干净）。

### 4.2 `curve25519` / `ed25519`（cofactor>1）：**不能**只依赖 `kp.validate()`

因为 `curve.validate` 对这两类不检查子群（`mont.js:21`、`edwards.js:99`），且 `kp.validate()` 的 `n·P==O` 在 Montgomery 上会误判（3.2），`derive()` 本身又只做点级校验。就 `ed25519` 而言，`kp.validate()` 的 `n·P==O` 确实能拒绝非子群点，但 `derive()` **根本不调用它**；而 `curve25519` 上 `kp.validate()` 也可能对 2-torsion 放行。即使 `kp.validate()` 返回 true，`derive()` 仍可能返回 `0` 或低熵值。**有依据的组合必须额外使用 4.3 的结果检查与第 5 节的加固。**

### 4.3 为什么必须检查派生结果

- 无穷远/低阶 `pub` 会让 `pub.mul(priv)` 得到无穷远或 X=0：short 的无穷远点 `getX()`/`derive()` 抛 `Cannot read properties of null`，edwards/mont 的无穷远点 `derive()` 直接返回 `0`。若调用方把异常吞掉、或把 0 当共享秘密送进 KDF，就等于使用零熵密钥。
- 小群攻击下（针对**未钳位**的 `ec` 路径），攻击者反复送阶 2/4/8 点即可把受害者私钥**对 n 的低 1~3 位**（即 `d mod 2/4/8`）探出（实测 ed25519 阶 4 点：奇数私钥只有 2 种输出、`priv≡2 (mod 4)` 输出恒 0）。这是“派生成功”与“安全共享秘密”之间**获取不到同义**的直接证据。
- 因此：**`Z.isZero()`（或全零字节、或与点相关的最短秘密长度）为假** 是“有依据”的必要条件。

### 4.4 三方 ECDH（README 的 `A.getPublic().mul(B.getPrivate())` 链式）

README 第 148-168 行的三方用法**完全绕过 `validate/derive`**，直接 `Point.mul`。这条路径**没有任何库内校验**（表：末行）。实测该示例能算出三方一致的代数结果，但它**不是“有依据”的**——没有曲线归属、没有子群、没有结果检查。**不应把 README 的多人示例当作安全 ECDH 样例。**

### 4.5 判定准则（建议写成协议前置条件）

一次 ECDH 结果可视为“有依据”，当且仅当同时满足：
1. 双方对曲线参数（名字/完整 domain params）有**带认证的**一致；
2. 对端点经**压缩编码或 `{x,y}` 且落在曲线上**导入，**且** `kp.validate()` 对**同一 `ec` 的同一曲线**返回 true（不要跨曲线对象）；
3. 派生值 `Z ≥` 协议要求的最小位宽（推荐对**所有**曲线都做非 0 / 非全零检查，`curve25519` 尤其）；
4. 私钥来自库的 `genKeyPair` 或调用方的 CSPRNG，范围 `[1,n-1]`。

---

## 5. 三类保证的分类（拒绝 / 调用方条件 / 源码未证实）

### 5.1 库**已执行**的拒绝（可依赖）
- `short` 压缩解码对“x 无平方根”抛 `invalid point`（`short.js:194`）。
- `derive()` 对“完全不在曲线上”的点抛 `public point not validated`（`ec/key.js:103`）。
- `KeyPair.validate()` 对 `isInfinity` 与非 `n·P==O` 返回 false（`ec/key.js:43-48`）：对 `short`/`edwards` 这是**真正的子群拒绝**（`n·P==O` 能排除所有非 `n` 阶子群点）；对 `mont` 则可能对 `x=0` 放行（3.2）。其“曲线基准”是 `kp.ec`，非入参 `ec`。
- `PresetCurve` 构造时校验 `g.validate()` 与 `g*n==O`（`curves.js:22-23`）；这是库对**自身域参数**的承诺，不是对用户公钥的承诺。
- 曲名不存在时 `ec('name')` 抛 `Unknown curve`（`ec/index.js:19-20`）。

### 5.2 **依赖调用方**的条件（库不会替你保证）
- 用压缩编码（`0x02/0x03`）或 `{x,y}` 并保证同曲线；避免裸 `0x04`（3.4）与任意长度 Montgomery 字节（3.5）。
- 在 `derive()` 前调用 `kp.validate()`，且**不要把跨曲线的点/KeyPair 混用**（3.7）。
- 结果 `Z` 非 0、非全零、且长度达标（3.3 / 4.3）。
- 私钥范围 `[1,n-1]`（3.6）。
- 不要在 `curve25519`/`ed25519` 上只依赖 `validate()` 而不做结果检查（4.2）。
- 不要把 README 的三方 `Point.mul` 示例当作安全 ECDH（4.4）。

### 5.3 **源码尚不足以证实**的保证（本报告不宣称其为真）
- **常数时间**：`mul`/`mulAdd`/`validate`/`n·P` 都直接遍历位或做点运算；源码从未承诺常量时间或抗侧信道（如 `base.js:52-126`、`short.js:206-216`、`470-925`）。
- **`ec` 路径的 ed25519 子群**：`derive()` 只调 `point.validate()`，源码**没有**在 `ec/key.js:102-107` 里做子群归一化；`(0,-1)` / 阶 4 点是否“被拒”完全取决于私钥同余类（3.3），源码不保证全拒。
- **Montgomery 子群判定的正确性**：`KeyPair.validate()` 的 `n·P==O` 在 `curve25519` 的 `x=0`（2-torsion）上返回真（3.2），源码既未把 cofactor 纳入判定，测试也**没有**覆盖 `x=0`/`x=1` 边界；`curve.validate` 对真无穷远还会抛异常而非返回 false（见 1.3）。
- **非压缩/混合编码的曲线归属**：源码**明确没有**检查（`base.js:283-292`），因此“导入后是否安全”只取决于调用方后续是否 `validate/derive`。
- **跨曲线绑定**：源码对 `ec1.keyFromPublic(kpFromEc2)` 原样返回 `kpFromEc2`（`.ec` 仍是 ec2），且 `derive()` 只校验点自身曲线、**不比较 `pub.curve` 与 `ec.curve`**；源码**不承诺**任何“曲线-协议-用途”绑定（3.7、4.5）。

---

## 6. 保持合法协议兼容的加固建议（建议以**应用层封装**落地，不改变库的线格式/语义，因而兼容现有协议与既有互操作向量）

1. **强制压缩/显式曲线归属**：对外暴露 `importPeerPub(ec, bytes)`，要求 `0x02/0x03`（short）或 Montgomery 明确长度（32 字节），拒绝 `0x04`/`0x06`/`0x07` 供 `derive` 使用，除非先经 `kp.validate()` 通过。**这些只是“在使用前多加一道检查”，线格式不变，故不会破坏合法协议。**
2. **把 `kp.validate()` 作为 `derive` 前置**，并对**同曲线**对象生效：调用方应自己持有 `ec` 并对 `kp.validate().result===true` 断言；同时对 **cofactor>1** 的曲线（`curve25519`/`ed25519`）再执行**结果检查**（`Z!==0`、字节长度符合协议、非全零）。
3. **结果最小熵检查**：`if (Z.isZero() || Z.bitLength() < minBits) reject();` 视为协议级拒绝，与合法对端的正常输出无冲突（正常共享秘密几乎不会为 0）。
4. **私钥来源与范围**：只接受 `genKeyPair()` 或调用方 CSPRNG 且 `1 ≤ d < n`；**不要**用 `0`/`n`/超出范围的 `umod` 结果（3.6）。
5. **不要用 README 的三方 `Point.mul` 示例**做安全 ECDH；如需多方，封装 `derive` 加结果检查。
6. **对 `curve25519` 导出的 x 坐标按 RFC 7748 语义使用**（不额外依赖 `isInfinity`/`n·P` 判定）；对 `ed25519` ECDH 应改用“X25519 语义的私钥钳位”或明确声明这是非标准 ECDH（`ec('ed25519')` 的 `derive` 不做钳位、不做子群，源码不承诺）。
7. **推荐的自检断言集**（用于应用测试，非库内）：
   - 同曲线：`ec.keyFromPublic(点来自同曲线).validate().result === true`；
   - 折中：对 `0x04`/混合/Montgomery 字节 **先 `kp.validate()`**；
   - 结果：`Z !== 0`；
   - 协议合法向量：现有 `test/ecdh-test.js` 的三条曲线与 twist 用例仍应通过（这些检查均为**增补断言**，不改变合法互操作）。
8. **若要库内加固（向后兼容的最小改动，本报告不建议直接改库，仅列出候选）**：
   - 在 `derive()` 内对 `curve25519`/`ed25519` 子群做归一化（cofactor 乘法后比较 `n·P==O`）并对 `Z` 做非零检查；
   - 在非压缩 `decodePoint` 后强制 `validate`；
   - `_importPrivate` 拒绝 `0`/越界，而非静默 `umod`；
   - `keyFromPublic(KeyPair)` 校验 `kp.ec === this`（或按曲线重新导入）。
   这些改动会**改变现有未文档化的宽松行为**，可能与依赖宽松导入的调用方不兼容——因此报告将其列为“可选库内加固”，应用层封装是**兼容性最优**的落地方式。

---

## 7. 一页速查

- 能导入 ≠ 在曲线上；在曲线上 ≠ 在素数阶子群；在子群 ≠ 派生值有熵。
- 只有“压缩 `short` 解码”与 `kp.validate()`（对 `short`/`edwards`、且用该 KeyPair 自身曲线）给出实质子群承诺；`derive()` 只给曲线归属承诺（且不绑定调用方 `ec` 的曲线）。
- `derive()` 的库内拒绝只覆盖“完全不在曲线”，且**不含**无穷远、子群、结果检查；`KeyPair.validate()` 才含无穷远 + 子群。
- `curve25519` 的 `x=0` 可被 `validate()` 判 true、`derive()` 返回 0；`ed25519` 阶 2/4 点在 `ec` 路径不被 `derive()` 拒绝，且泄漏私钥低位。
- 安全组合 = 同曲线导入 + `kp.validate()`（同曲线）+ 结果非 0 + 私钥范围/来源合规；线格式与合法互操作不受影响。

### 附：关键源码座标
- 校验与派生：`ec/key.js:20-28, 40-51, 84-99, 102-107`
- 解码：`curve/base.js:270-292`（短/通用）、`curve/mont.js:46-48`、`edwards.js:50-97`
- 曲线级校验：`short.js:206-216`、`edwards.js:99-112`、`mont.js:21-28`
- 无穷远判定：`short.js:361-363`、`edwards.js:167-172`、`mont.js:77-80`
- 私钥导入：`ec/key.js:76-82`；`genKeyPair`：`ec/index.js:69-78`
- 域参数自检：`curves.js:22-23`；不支持曲线：`ec/index.js:19-20`
