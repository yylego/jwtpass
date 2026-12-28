<!-- TEMPLATE (ZH) BEGIN: BADGES -->

[![GitHub Workflow Status (branch)](https://img.shields.io/github/actions/workflow/status/yylego/jwtpass/release.yml?branch=main&label=BUILD)](https://github.com/yylego/jwtpass/actions/workflows/release.yml?query=branch%3Amain)
[![GoDoc](https://pkg.go.dev/badge/github.com/yylego/jwtpass)](https://pkg.go.dev/github.com/yylego/jwtpass)
[![Coverage Status](https://img.shields.io/coveralls/github/yylego/jwtpass/main.svg)](https://coveralls.io/github/yylego/jwtpass?branch=main)
[![Supported Go Versions](https://img.shields.io/badge/Go-1.27%2B-lightgrey.svg)](https://go.dev/)
[![GitHub Release](https://img.shields.io/github/release/yylego/jwtpass.svg)](https://github.com/yylego/jwtpass/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/yylego/jwtpass)](https://goreportcard.com/report/github.com/yylego/jwtpass)

<!-- TEMPLATE (ZH) CLOSE: BADGES -->

# jwtpass

签发和核验短期有效的 JWT 通行证，让一个站点告诉各个应用来访的账号是谁。

---

<!-- TEMPLATE (ZH) BEGIN: LANGUAGE NAVIGATION -->

## 英文文档

[ENGLISH README](README.md)

<!-- TEMPLATE (ZH) CLOSE: LANGUAGE NAVIGATION -->

## 使用场景

账号都在一个站点上，另有几个独立运行的应用，每个应用都需要知道来访的是谁。

- **Mint** 运行在站点上。账号登录以后，由它签发一张通行证，写明账号是谁、要去哪个应用、几时到期。
- **Gate** 运行在各个应用里。它只凭公钥核验通行证，不用部署服务，也不发网络请求。

中间件用的是 `net/http` 的写法，签名由 [golang-jwt](https://github.com/golang-jwt/jwt) 完成。

## 安装

```bash
go get github.com/yylego/jwtpass
```

## 使用

把站点和应用写在同一个程序里：

```go
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/yylego/jwtpass"
	"github.com/yylego/rese"
)

func main() {
	// 私钥只创建一次并保存好，真实站点从文件读取
	privatePem := rese.A1(jwtpass.NewPrivatePem(jwtpass.AlgEdDSA))

	// 拥有账号的站点：保管私钥，账号登录以后签发通行证
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, privatePem, 5*time.Minute))
	signed := rese.P1(mint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	}))

	// 接入的应用：只有公钥，放行带着有效通行证的请求
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:        "demo-site",
		Alg:        jwtpass.AlgEdDSA,
		PublicPems: [][]byte{rese.A1(mint.PublicPem())},
	}))
	app := httptest.NewServer(gate.Validate(reject)(http.HandlerFunc(greet)))
	defer app.Close()

	// 网页：带着通行证访问应用
	visit(app.URL, "Bearer "+signed.Token)
	visit(app.URL, "Bearer wrong-token")
}

func greet(w http.ResponseWriter, req *http.Request) {
	pass, ok := jwtpass.FromContext(req.Context())
	if !ok {
		http.Error(w, "no pass in context", http.StatusInternalServerError)
		return
	}
	rese.V1(fmt.Fprintf(w, "hello %s from %s", pass.Account.Name, pass.Iss))
}

// reject 在应用这边记下原因，回应里只有 401
func reject(w http.ResponseWriter, req *http.Request, cause error) {
	fmt.Println("rejected:", cause)
	jwtpass.Reject401(w, req, cause)
}

func visit(address string, authorization string) {
	req := rese.P1(http.NewRequest(http.MethodGet, address, nil))
	req.Header.Set("Authorization", authorization)
	resp := rese.P1(http.DefaultClient.Do(req))
	defer rese.F0(resp.Body.Close)
	fmt.Println(resp.StatusCode, string(rese.A1(io.ReadAll(resp.Body))))
}
```

⬆️ **源码:** [源码](internal/demos/demo1x/main.go)

输出：

```text
200 hello alice from demo-site
rejected: check pass is wrong: token is malformed: token contains an invalid number of segments
401 Unauthorized
```

## 生成密钥

```bash
openssl genpkey -algorithm ed25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
```

站点保管 `private.pem`，各个应用拿 `public.pem`。每个文件只能有一个 PEM 块，分别是 `PRIVATE KEY`（PKCS#8）和 `PUBLIC KEY`（PKIX），上面的命令生成的就是这种。这是 Ed25519 密钥，写作 `AlgEdDSA`。2048 位以上的 RSA 密钥同样可用，写作 `AlgRS256`。每个站点只用其中一种，在 `NewMint` 和 `Trust` 里都要写明，密钥对不上时启动就报错。Go 程序里也可以用 `jwtpass.NewPrivatePem(alg)` 创建私钥，再用 `mint.PublicPem()` 得到公钥。

## 核验内容

- 签名所用的密钥属于通行证里写的那个站点，并且用的是 `Trust` 里写明的签名算法
- 通行证是签给这个应用的，签给别的应用的不放行
- 通行证写有到期时刻并且没有过期，容许 30 秒的时钟误差
- 通行证写有签发时刻（`iat`）或生效时刻（`nbf`）的，该时刻已经到来，容许同样的误差
- 通行证写有账号

## 网页换证

通行证几分钟就到期，网页要不停地换新的。把下面的 `pass.js` 复制到网页项目里就能用：

```js
// createPassStore 保管一个应用的通行证，发请求时顺便换新，不用定时器
// endpoint 是站点发通行证的地址，onAccountChange 在换了账号登录时执行
// 站点跟网页不同源时，给第一个 fetch 加上 credentials: 'include'
export function createPassStore(endpoint, onAccountChange) {
  let pass = null;
  let pending = null; // 正在进行的换证，同时要用的共用这一次
  let round = 0; // 换了账号就加一，之前发出的结果作废

  async function requestPass() {
    const started = round;
    const sentAt = Date.now();
    const resp = await fetch(endpoint, {
      method: "POST",
      signal: AbortSignal.timeout(10_000),
    });
    if (!resp.ok) throw new Error(`cannot get a pass, status ${resp.status}`);
    const { token, expiresIn, uniqueId } = await resp.json();
    if (started !== round)
      throw new Error("the account has signed out, this pass is discarded");
    const changed = pass !== null && pass.uniqueId !== uniqueId;
    pass = {
      token,
      uniqueId,
      renewAt: sentAt + expiresIn * 800,
      expiresAt: sentAt + expiresIn * 1000,
    };
    if (changed) {
      round++;
      onAccountChange();
      throw new Error("a different account has signed in");
    }
    return token;
  }

  function renew() {
    if (pending === null) {
      const current = requestPass().finally(() => {
        if (pending === current) pending = null;
      });
      pending = current;
    }
    return pending;
  }

  // getToken 返回没有过期的令牌。有效期只剩最后五分之一时，在后台换新的，手里这张接着用
  async function getToken() {
    if (pass === null || Date.now() >= pass.expiresAt) return renew();
    if (Date.now() >= pass.renewAt)
      renew().catch((cause) =>
        console.warn("keep using the current pass:", cause),
      );
    return pass.token;
  }

  // send 跟 fetch 用法一样，自动带上通行证。收到 401 就换一张再发一次，第二次仍是 401 就交给页面处理
  async function send(address, options = {}) {
    const attempt = (token) => {
      const headers = new Headers(options.headers);
      headers.set("Authorization", `Bearer ${token}`);
      return fetch(address, { ...options, headers });
    };
    const token = await getToken();
    const started = round;
    const resp = await attempt(token);
    if (resp.status !== 401 || started !== round) return resp;
    return attempt(await renew());
  }

  // drop 丢掉通行证，退出登录时调用
  function drop() {
    round++;
    pass = null;
    pending = null;
  }

  return { getToken, send, drop };
}
```

⬆️ **源码:** [源码](internal/demos/demo2x/pass.js)

在页面里这样用：

```js
const store = createPassStore("/site/pass", () => location.reload());
const resp = await store.send("/app/greet");
```

后端要有一个发通行证的接口，下面把它和应用写在同一个程序里：

```go
package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/yylego/jwtpass"
	"github.com/yylego/rese"
)

//go:embed index.html pass.js
var pages embed.FS

func main() {
	privatePem := rese.A1(jwtpass.NewPrivatePem(jwtpass.AlgEdDSA))
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, privatePem, 5*time.Minute))
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:        "demo-site",
		Alg:        jwtpass.AlgEdDSA,
		PublicPems: [][]byte{rese.A1(mint.PublicPem())},
	}))

	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(pages))
	mux.Handle("POST /site/pass", handOut(mint))
	mux.Handle("GET /app/greet", gate.Validate(jwtpass.Reject401)(http.HandlerFunc(greet)))

	fmt.Println("open this page: http://127.0.0.1:28451")
	log.Fatal(http.ListenAndServe("127.0.0.1:28451", mux))
}

// handOut 是站点给网页发通行证的接口
func handOut(mint *jwtpass.Mint) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		// 真实站点从登录会话里取账号，没有登录就返回 401
		signed, err := mint.Sign("demo-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		if err != nil {
			http.Error(w, "cannot sign a pass", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		rese.V1(w.Write(rese.A1(json.Marshal(map[string]any{
			"token":     signed.Token,
			"expiresIn": time.Until(signed.ExpiresAt).Seconds(), // 发剩余的秒数，因为访问者机器上的时钟可能不准
			"uniqueId":  signed.UniqueID,
		}))))
	}
}

func greet(w http.ResponseWriter, req *http.Request) {
	pass, ok := jwtpass.FromContext(req.Context())
	if !ok {
		http.Error(w, "no pass in context", http.StatusInternalServerError)
		return
	}
	rese.V1(fmt.Fprintf(w, "hello %s from %s", pass.Account.Name, pass.Iss))
}
```

⬆️ **源码:** [源码](internal/demos/demo2x/main.go)，同目录的 [index.html](internal/demos/demo2x/index.html) 是它的页面。

## 使用须知

通行证由站点签发，经网页带到应用，下面按这三方分开写。登录、密码和权限不归这个包管，仍由站点和各个应用负责。

### 签发站点

- **有效时长**：签出去的通行证在到期前收不回来，所以时长要短，例如 5 分钟，到期前由网页来换新的。
- **停用账号**：站点每次签发前都核对账号还能不能用。停用以后不再签发，手里那张到期就进不去，所以有效时长就是停用生效的最长等待。
- **站点名字**：每个站点的 `Iss` 都要不同。同一个名字列两次，`NewGate` 会报错，因为两个站点共用一个名字，账号就会混在一起。名字用起来以后不要再改：`UniqueID()` 由 `Iss` 和账号 ID 算出，改了名字，每个账号在应用里都成了新账号。
- **更换密钥**：把新旧两把公钥都放进 `PublicPems`，再更换站点上的私钥。旧通行证全部到期后去掉旧公钥。私钥泄露时不要等，马上去掉旧公钥。

### 前端网页

- **按时换证**：上面的 `pass.js` 已经处理好这几件事，自己另写时也要顾到：换证没换成，手里那张没过期就接着用；每次换证都有时限；退出登录或换了账号，途中才回来的旧结果作废；收到 401 只多试一次。
- **退出登录**：退出时调用 `store.drop()`，否则手里那张到期前仍在使用。
- **长连接**：连接期间要续期的，隔一分钟左右调用一次 `store.getToken()`，得到的令牌变了就在连接上发过去。
- **分辨换人**：换到新的一张不等于换了人。`SignedPass.UniqueID` 跟应用里的 `pass.UniqueID()` 是同一个值，续期时不变，换了账号才变，`pass.js` 就靠它分辨。它不能当作身份证明，令牌仍要由应用的后端核验。

### 接入应用

- **区分账号**：两个站点可能各有一个账号 `1001`。存进应用的数据库时用 `pass.UniqueID()`，不要单存 `pass.Account.ID`。
- **查找账号**：`UniqueID()` 不能倒推出是谁。在应用的账号表里，把 `pass.Iss` 和 `pass.Account.ID` 存在它旁边，看到一行就知道是哪个站点的哪个账号。反过来，站点说某个账号要删除时，用 `(&jwtpass.Pass{Iss: iss, Account: jwtpass.Account{ID: id}}).UniqueID()` 算出同一个值，就找得到那一行。
- **拒绝原因**：回应里只有 401，不写原因。像上面示例的 `reject` 那样把 `cause` 记进日志，就看得到是过期、签给了别的应用，还是站点不受信任。代码里要区分时用 `errors.Is(cause, jwt.ErrTokenExpired)`，这些错误值来自 golang-jwt。
- **游客访问**：对游客开放的应用用 `gate.ValidateOrGuest` 代替 `gate.Validate`。来的是游客时，`FromContext` 返回的 `ok` 为 false。无效的通行证仍会拒绝，这样通行证过期的人会去换新的，不会悄悄变成游客。不在中间件里核验时用 `gate.CheckRequest(req)`，返回 `jwtpass.ErrNoToken` 表示来的是游客。`NewGate` 也可以一个站点都不写：游客照常访问，任何通行证都不放行。
- **多种令牌**：`Authorization` 里还会带 API 密钥时，先用 `jwtpass.TokenFromRequest(req)` 取出令牌，看清是哪一种，是通行证再交给 `gate.Check(token)`。
- **Kratos**：把中间件交给 `http.Filter(gate.Validate(jwtpass.Reject401))`，它对这个 HTTP 服务的每条路由都生效，但管不到同时开着的 gRPC 服务。gRPC 那边要自己取出令牌交给 `gate.Check(token)`，再用 `jwtpass.NewContext` 放进 context，后面的代码照样用 `FromContext` 取出。
- **单独测试**：测试应用时不需要真的站点。用 `NewPrivatePem` 创建一把密钥，在测试里自己 `NewMint` 签发，`Trust` 里填它的公钥。
- **CORS**：浏览器发的预检请求不带 `Authorization`。CORS 中间件要套在 `gate.Validate` 外面，否则预检请求会得到 401。
- **WebSocket**：浏览器不能给 WebSocket 设置 `Authorization`。把令牌放在第一条消息里发送，再交给 `gate.Check(token)`。连接期间用 `pass.HasExpired()` 检查，到期就断开：它容许的时钟误差跟 `gate.Check` 一致。想不断线续期，页面就在同一条连接上发来新令牌：同样交给 `gate.Check`，再拿 `UniqueID()` 跟正在用的通行证比。一样就换上新的；不一样说明换了人登录，断开连接，让页面重新连。

<!-- TEMPLATE (ZH) BEGIN: STANDARD PROJECT FOOTER -->
<!-- VERSION 2025-11-25 03:52:28.131064 +0000 UTC -->

## 📄 许可证类型

MIT 许可证 - 详见 [LICENSE](LICENSE)。

---

## 💬 联系与反馈

非常欢迎贡献代码！报告 BUG、建议功能、贡献代码：

- 🐛 **问题报告？** 在 GitHub 上提交问题并附上重现步骤
- 💡 **新颖思路？** 创建 issue 讨论
- 📖 **文档疑惑？** 报告问题，帮助我们完善文档
- 🚀 **需要功能？** 分享使用场景，帮助理解需求
- ⚡ **性能瓶颈？** 报告慢操作，协助解决性能问题
- 🔧 **配置困扰？** 询问复杂设置的相关问题
- 📢 **关注进展？** 关注仓库以获取新版本和功能
- 🌟 **成功案例？** 分享这个包如何改善工作流程
- 💬 **反馈意见？** 欢迎提出建议和意见

---

## 🔧 代码贡献

新代码贡献，请遵循此流程：

1. **Fork**：在 GitHub 上 Fork 仓库（使用网页界面）
2. **克隆**：克隆 Fork 的项目（`git clone https://github.com/yourname/repo-name.git`）
3. **导航**：进入克隆的项目（`cd repo-name`）
4. **分支**：创建功能分支（`git checkout -b feature/xxx`）
5. **编码**：实现您的更改，并给主要用法写测试
6. **测试**：（Golang 项目）确保测试通过（`go test ./...`）并遵循 Go 代码风格约定
7. **文档**：面向用户的更改需要更新文档
8. **暂存**：暂存更改（`git add .`）
9. **提交**：提交更改（`git commit -m "Add feature xxx"`）
10. **推送**：推送到分支（`git push origin feature/xxx`）
11. **PR**：在 GitHub 上打开 Merge Request（在 GitHub 网页上）并提供详细描述

请确保测试通过并包含相关的文档更新。

---

## 🌟 项目支持

非常欢迎通过提交 Merge Request 和报告问题来贡献此项目。

**项目支持：**

- ⭐ **给予星标**如果项目对您有帮助
- 🤝 **分享项目**给团队成员和（golang）编程朋友
- 📝 **撰写博客**关于开发工具和工作流程 - 我们提供写作支持
- 🌟 **加入生态** - 致力于支持开源和（golang）开发场景

**祝你用这个包编程愉快！** 🎉🎉🎉

<!-- TEMPLATE (ZH) CLOSE: STANDARD PROJECT FOOTER -->
