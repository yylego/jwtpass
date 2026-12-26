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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/yylego/jwtpass"
	"github.com/yylego/rese"
)

func main() {
	// 拥有账号的站点：保管私钥，账号登录以后签发通行证
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, newPrivatePem(), 5*time.Minute))
	signed := rese.P1(mint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	}))

	// 应用：只有公钥，放行带着有效通行证的请求
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:       "demo-site",
		Alg:       jwtpass.AlgEdDSA,
		PublicPem: rese.A1(mint.PublicPem()),
	}))
	app := httptest.NewServer(gate.Validate(jwtpass.Reject401)(http.HandlerFunc(greet)))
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

func visit(address string, authorization string) {
	req := rese.P1(http.NewRequest(http.MethodGet, address, nil))
	req.Header.Set("Authorization", authorization)
	resp := rese.P1(http.DefaultClient.Do(req))
	defer rese.F0(resp.Body.Close)
	fmt.Println(resp.StatusCode, string(rese.A1(io.ReadAll(resp.Body))))
}

// newPrivatePem 当场生成一把密钥，让示例能独立运行，真实站点从文件读取密钥
func newPrivatePem() []byte {
	_, private := rese.V2(ed25519.GenerateKey(rand.Reader))
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: rese.A1(x509.MarshalPKCS8PrivateKey(private)),
	})
}
```

⬆️ **源码:** [源码](internal/demos/demo1x/main.go)

输出：

```text
200 hello alice from demo-site
401 Unauthorized
```

## 生成密钥

```bash
openssl genpkey -algorithm ed25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
```

站点保管 `private.pem`，各个应用拿 `public.pem`。每个文件只能有一个 PEM 块，分别是 `PRIVATE KEY`（PKCS#8）和 `PUBLIC KEY`（PKIX），上面的命令生成的就是这种。这是 Ed25519 密钥，写作 `AlgEdDSA`。2048 位以上的 RSA 密钥同样可用，写作 `AlgRS256`。每个站点只用其中一种，在 `NewMint` 和 `Trust` 里都要写明，密钥对不上时启动就报错。

## 核验内容

- 签名所用的密钥属于通行证里写的那个站点，并且用的是 `Trust` 里写明的签名算法
- 通行证是签给这个应用的，签给别的应用的不放行
- 通行证写有到期时刻并且没有过期，容许 30 秒的时钟误差
- 通行证写有账号

## 使用须知

- **区分账号**：两个站点可能各有一个账号 `1001`。应用的数据库里存 `pass.UniqueID()`，不要单存 `pass.Account.ID`。
- **有效时长**：签出去的通行证在到期前收不回来。时长要短，例如 5 分钟，由网页赶在 `ExpiresAt` 到来前向站点换一张新的。
- **游客访问**：对游客开放的应用可以不用中间件，改用 `gate.CheckRequest(req)`，返回 `jwtpass.ErrNoToken` 表示来的是游客。`NewGate` 也可以一个站点都不写：游客照常访问，任何通行证都不放行。
- **更换密钥**：在 `NewGate` 里把同一个站点列两次，新旧公钥各一次，`Alg` 保持一样，再更换站点上的私钥。旧通行证全部到期后去掉旧公钥。
- **Kratos**：把中间件交给 `http.Filter(gate.Validate(jwtpass.Reject401))`，它对这个 HTTP 服务的每条路由都生效。
- **CORS**：浏览器发的预检请求不带 `Authorization`。CORS 中间件要套在 `gate.Validate` 外面，否则预检请求会得到 401。
- **WebSocket**：浏览器不能给 WebSocket 设置 `Authorization`。把令牌放在第一条消息里发送，再交给 `gate.Check(token)`。连接期间用 `pass.HasExpired()` 检查，到期就断开：它容许的时钟误差跟 `gate.Check` 一致。
- **职责范围**：登录、密码和权限仍由站点和各个应用负责。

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
