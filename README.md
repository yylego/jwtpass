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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/yylego/jwtpass"
	"github.com/yylego/rese"
)

func main() {
	// Create the private key once and save it, a site in production reads it from a file
	privatePem := rese.A1(jwtpass.NewPrivatePem(jwtpass.AlgEdDSA))

	// The site that owns the accounts: holds the private key, signs a pass once the account has signed in
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, privatePem, 5*time.Minute))
	signed := rese.P1(mint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	}))

	// The app: holds the public key alone, lets requests with a sound pass through
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:        "demo-site",
		Alg:        jwtpass.AlgEdDSA,
		PublicPems: [][]byte{rese.A1(mint.PublicPem())},
	}))
	app := httptest.NewServer(gate.Validate(reject)(http.HandlerFunc(greet)))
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

// reject notes the cause on the app's side, the response says just 401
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

⬆️ **Source:** [Source](internal/demos/demo1x/main.go)

Output:

```text
200 hello alice from demo-site
rejected: check pass is wrong: token is malformed: token contains an invalid number of segments
401 Unauthorized
```

## Making Keys

```bash
openssl genpkey -algorithm ed25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
```

The site keeps `private.pem`. The apps get `public.pem`. Each file must contain a single PEM block: `PRIVATE KEY` (PKCS#8) and `PUBLIC KEY` (PKIX), as the commands above produce. These are Ed25519 keys, stated as `AlgEdDSA`. RSA keys of 2048 bits and up are supported too, stated as `AlgRS256`. Each site uses just one of the two, and states it in both `NewMint` and `Trust`: a key that does not match is reported at startup. A Go program can make the private key with `jwtpass.NewPrivatePem(alg)`, and `mint.PublicPem()` gives the public one.

## Validation Rules

- The pass is signed with a key that belongs to the site named in it, using the signing method stated in `Trust`
- The pass is made out to this app, one made out to a different app is rejected
- The pass has an expiration and has not expired, with 30 seconds of tolerance on clock differences
- The issue time (`iat`) and the start time (`nbf`), when the pass states them, have come, with the same tolerance
- The pass names an account

## Renewing on the Web Page

A pass expires within minutes, so the web page keeps getting new ones. Put this `pass.js` in the web project:

```js
// createPassStore holds the pass of one app and renews it when a request needs it, with no timers
// endpoint is where the site hands out passes, onAccountChange runs once a different account has signed in
// When the site is on a different origin, add credentials: 'include' to the first fetch
export function createPassStore(endpoint, onAccountChange) {
  let pass = null;
  let pending = null; // The request in progress, those that need a pass meanwhile share it
  let round = 0; // Goes up when the account changes, results from a past round are discarded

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

  // getToken gives a token that has not expired. In the last fifth of its lifetime a new one is requested in the background
  async function getToken() {
    if (pass === null || Date.now() >= pass.expiresAt) return renew();
    if (Date.now() >= pass.renewAt)
      renew().catch((cause) =>
        console.warn("keep using the current pass:", cause),
      );
    return pass.token;
  }

  // send works as fetch does, with the pass attached. On a 401 it gets a new pass and sends once more, a second 401 goes to the page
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

  // drop forgets the pass, use it when the person signs out
  function drop() {
    round++;
    pass = null;
    pending = null;
  }

  return { getToken, send, drop };
}
```

⬆️ **Source:** [Source](internal/demos/demo2x/pass.js)

Use it in the page:

```js
const store = createPassStore("/site/pass", () => location.reload());
const resp = await store.send("/app/greet");
```

The backend needs an endpoint that hands out passes. Here it is, with the app in the same program:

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

// handOut is the endpoint on the site that gives the web page a pass
func handOut(mint *jwtpass.Mint) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		// A site in production takes the account from the session, and responds 401 when no one has signed in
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
			"expiresIn": time.Until(signed.ExpiresAt).Seconds(), // Seconds left, since the clock of the visiting machine can be wrong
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

⬆️ **Source:** [Source](internal/demos/demo2x/main.go), with its page in [index.html](internal/demos/demo2x/index.html) next to it.

## Notes

The site signs the pass, the web page carries it, and the app checks it, so the notes come in these three parts. Sign-in, passwords and permissions are not in this package, the site and the apps take care of them.

### On the Site

- **Lifetime**: a signed pass cannot be taken back before it expires, so keep it short, such as 5 minutes, and let the web page request a new one ahead of that.
- **Blocked accounts**: the site checks each time it signs that the account has not been blocked. Once blocked, the account gets no new pass and is out when the current one expires, so the lifetime is the longest a block takes to work.
- **Site names**: each site needs its own `Iss`. `NewGate` rejects the same name listed twice, since two sites sharing a name would mix up the accounts of both. Do not rename a site once it is in use: `UniqueID()` is computed from `Iss` and the account ID, so with a new name each account becomes a new one in the apps.
- **Replacing keys**: put both the old and the new public key in `PublicPems`, then switch the private key on the site. Drop the old one when its passes have expired. If the private key has leaked, do not wait, drop the old public key at once.

### On the Web Page

- **Renewing in time**: `pass.js` above takes care of these points, and code written in its place needs to do the same: when the site cannot give a new pass, keep using the current one as long as it has not expired; put a time limit on each request to the site; once the person signs out, and once the account changes, discard results that come back late; on a 401, send the request once more and then stop.
- **Signing out**: use `store.drop()`, otherwise the current pass stays in use up to its expiration.
- **Long connections**: to renew while connected, use `store.getToken()` about once a minute, and send the token on the connection when it has changed.
- **Noticing a new person**: a new pass does not mean a new person. `SignedPass.UniqueID` is the same value as `pass.UniqueID()` in the app, stays the same when the pass is renewed, and changes with the account, which is how `pass.js` knows. It proves nothing, the app's backend must check the token.

### In the App

- **Telling accounts apart**: two sites can each have an account `1001`. Save `pass.UniqueID()` in the app's database, not `pass.Account.ID` alone.
- **Finding accounts**: `UniqueID()` cannot be turned back into a person. In the app's account table, save `pass.Iss` and `pass.Account.ID` next to it, so each row says which account on which site it is. In the opposite direction, when the site says an account is to be removed, `(&jwtpass.Pass{Iss: iss, Account: jwtpass.Account{ID: id}}).UniqueID()` gives the same value and finds the row.
- **Causes of rejection**: the response says just 401. Log the `cause`, as `reject` does in the demo above, to see which case it is: an expired pass, one made out to a different app, one from a site that is not trusted. To distinguish them in code use `errors.Is(cause, jwt.ErrTokenExpired)` and the like, these come from golang-jwt.
- **Guests**: an app open to guests uses `gate.ValidateOrGuest` in place of `gate.Validate`. With a guest, `FromContext` gives `ok` as false. A bad pass is rejected as before, so someone whose pass has expired gets a new one and does not become a guest with no notice. Outside a middleware use `gate.CheckRequest(req)`, `jwtpass.ErrNoToken` means a guest is visiting. `NewGate` accepts an app with no trusted sites too: guests come in, and no pass is accepted.
- **Different kinds of tokens**: when `Authorization` carries API keys too, take the token out with `jwtpass.TokenFromRequest(req)`, look at which kind it is, and hand passes to `gate.Check(token)`.
- **Kratos**: hand the middleware to `http.Filter(gate.Validate(jwtpass.Reject401))`. It covers each route of that HTTP service, but not a gRPC service running next to it. There, take the token out, hand it to `gate.Check(token)`, and put the pass in the context with `jwtpass.NewContext`, so the code that comes next can use `FromContext` too.
- **Testing an app alone**: no site is needed to test an app. Create a key with `NewPrivatePem`, sign passes in the test with a Mint of its own, and put its public key in `Trust`.
- **CORS**: browsers send preflight requests with no `Authorization`. Put the CORS middleware outside `gate.Validate`, otherwise preflight requests get 401.
- **WebSocket**: browsers cannot set `Authorization` on a WebSocket. Send the token in the first message and hand it to `gate.Check(token)`. While the connection is open, check `pass.HasExpired()` and close it once the pass has expired: it has the same clock tolerance as `gate.Check`. To renew without a reconnect, the page sends the new token on the same connection: hand it to `gate.Check` too, then compare `UniqueID()` with that of the pass in use. On a match, replace the pass. On a mismatch, someone else has signed in: close the connection and let the page connect again.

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
