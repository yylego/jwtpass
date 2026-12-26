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
