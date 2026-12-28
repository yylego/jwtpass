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
