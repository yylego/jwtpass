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
