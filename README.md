<!-- TEMPLATE (EN) BEGIN: BADGES -->

[![GitHub Workflow Status (branch)](https://img.shields.io/github/actions/workflow/status/yylego/jwtpass/release.yml?branch=main&label=BUILD)](https://github.com/yylego/jwtpass/actions/workflows/release.yml?query=branch%3Amain)
[![GoDoc](https://pkg.go.dev/badge/github.com/yylego/jwtpass)](https://pkg.go.dev/github.com/yylego/jwtpass)
[![Coverage Status](https://img.shields.io/coveralls/github/yylego/jwtpass/main.svg)](https://coveralls.io/github/yylego/jwtpass?branch=main)
[![Supported Go Versions](https://img.shields.io/badge/Go-1.27%2B-lightgrey.svg)](https://go.dev/)
[![GitHub Release](https://img.shields.io/github/release/yylego/jwtpass.svg)](https://github.com/yylego/jwtpass/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/yylego/jwtpass)](https://goreportcard.com/report/github.com/yylego/jwtpass)

<!-- TEMPLATE (EN) CLOSE: BADGES -->

# jwtpass

Issue and validate short-lived JWT passes, so the apps of one site know who the visiting account is.

---

<!-- TEMPLATE (EN) BEGIN: LANGUAGE NAVIGATION -->

## CHINESE README

[中文说明](README.zh.md)

<!-- TEMPLATE (EN) CLOSE: LANGUAGE NAVIGATION -->

## Use Case

One site owns the accounts. Some apps run apart from it, and each one needs to know who is visiting.

- **Mint** runs on the site. Once an account has signed in, it signs a pass that says who the account is, which app the pass is meant to reach, and when it expires.
- **Gate** runs in each app. It validates the pass with the public key alone: no service to run, no network calls.

It works with `net/http`, and signing is done with [golang-jwt](https://github.com/golang-jwt/jwt).

## Installation

```bash
go get github.com/yylego/jwtpass
```

## Usage

The site and the app in one program:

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
	// The site that owns the accounts: holds the private key, signs a pass once the account has signed in
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, newPrivatePem(), 5*time.Minute))
	signed := rese.P1(mint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	}))

	// The app: holds the public key alone, lets requests with a sound pass through
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:       "demo-site",
		Alg:       jwtpass.AlgEdDSA,
		PublicPem: rese.A1(mint.PublicPem()),
	}))
	app := httptest.NewServer(gate.Validate(jwtpass.Reject401)(http.HandlerFunc(greet)))
	defer app.Close()

	// The web page: sends the pass to the app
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

// newPrivatePem makes a key on the spot to keep the demo self-contained, a site in production reads its key from a file
func newPrivatePem() []byte {
	_, private := rese.V2(ed25519.GenerateKey(rand.Reader))
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: rese.A1(x509.MarshalPKCS8PrivateKey(private)),
	})
}
```

⬆️ **Source:** [Source](internal/demos/demo1x/main.go)

Output:

```text
200 hello alice from demo-site
401 Unauthorized
```

## Making Keys

```bash
openssl genpkey -algorithm ed25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
```

The site keeps `private.pem`. The apps get `public.pem`. Each file must contain a single PEM block: `PRIVATE KEY` (PKCS#8) and `PUBLIC KEY` (PKIX), as the commands above produce. These are Ed25519 keys, stated as `AlgEdDSA`. RSA keys of 2048 bits and up are supported too, stated as `AlgRS256`. Each site uses just one of the two, and states it in both `NewMint` and `Trust`: a key that does not match is reported at startup.

## Validation Rules

- The pass is signed with a key that belongs to the site named in it, using the signing method stated in `Trust`
- The pass is made out to this app, one made out to a different app is rejected
- The pass has an expiration and has not expired, with 30 seconds of tolerance on clock differences
- The pass names an account

## Notes

- **Telling accounts apart**: two sites can each have an account `1001`. Save `pass.UniqueID()` in the app's database, not `pass.Account.ID` alone.
- **Lifetime**: a signed pass cannot be taken back before it expires. Keep it short, such as 5 minutes, and have the web page request a new one from the site ahead of `ExpiresAt`.
- **Guests**: an app open to guests can use `gate.CheckRequest(req)` in place of the middleware. `jwtpass.ErrNoToken` means a guest is visiting. `NewGate` accepts an app with no trusted sites too: guests come in, and no pass is accepted.
- **Replacing keys**: list the site twice in `NewGate`, once with each public key and the same `Alg`, then switch the private key on the site. Drop the old one when its passes have expired.
- **Kratos**: hand the middleware to `http.Filter(gate.Validate(jwtpass.Reject401))`. It covers each route of that HTTP service.
- **CORS**: browsers send preflight requests with no `Authorization`. Put the CORS middleware outside `gate.Validate`, otherwise preflight requests get 401.
- **WebSocket**: browsers cannot set `Authorization` on a WebSocket. Send the token in the first message and hand it to `gate.Check(token)`. While the connection is open, check `pass.HasExpired()` and close it once the pass has expired: it has the same clock tolerance as `gate.Check`.
- **Out of scope**: sign-in, passwords and permissions belong to the site and the apps.

<!-- TEMPLATE (EN) BEGIN: STANDARD PROJECT FOOTER -->
<!-- VERSION 2025-11-25 03:52:28.131064 +0000 UTC -->

## 📄 License

MIT License - see [LICENSE](LICENSE).

---

## 💬 Contact & Feedback

Contributions are welcome! Report bugs, suggest features, and contribute code:

- 🐛 **Mistake reports?** Open an issue on GitHub with reproduction steps
- 💡 **Fresh ideas?** Create an issue to discuss
- 📖 **Documentation confusing?** Report it so we can improve
- 🚀 **Need new features?** Share the use cases to help us understand requirements
- ⚡ **Performance issue?** Help us optimize through reporting slow operations
- 🔧 **Configuration problem?** Ask questions about complex setups
- 📢 **Follow project progress?** Watch the repo to get new releases and features
- 🌟 **Success stories?** Share how this package improved the workflow
- 💬 **Feedback?** We welcome suggestions and comments

---

## 🔧 Development

New code contributions, follow this process:

1. **Fork**: Fork the repo on GitHub (using the webpage UI).
2. **Clone**: Clone the forked project (`git clone https://github.com/yourname/repo-name.git`).
3. **Navigate**: Navigate to the cloned project (`cd repo-name`)
4. **Branch**: Create a feature branch (`git checkout -b feature/xxx`).
5. **Code**: Implement the changes, with tests on the main use cases
6. **Testing**: (Golang project) Ensure tests pass (`go test ./...`) and follow Go code style conventions
7. **Documentation**: Update documentation to support client-facing changes
8. **Stage**: Stage changes (`git add .`)
9. **Commit**: Commit changes (`git commit -m "Add feature xxx"`)
10. **Push**: Push to the branch (`git push origin feature/xxx`).
11. **PR**: Open a merge request on GitHub (on the GitHub webpage) with detailed description.

Please ensure tests pass and include relevant documentation updates.

---

## 🌟 Support

Welcome to contribute to this project via submitting merge requests and reporting issues.

**Project Support:**

- ⭐ **Give GitHub stars** if this project helps you
- 🤝 **Share with teammates** and (golang) programming friends
- 📝 **Write tech blogs** about development tools and workflows - we provide content writing support
- 🌟 **Join the ecosystem** - committed to supporting open source and the (golang) development scene

**Have Fun Coding with this package!** 🎉🎉🎉

<!-- TEMPLATE (EN) CLOSE: STANDARD PROJECT FOOTER -->
