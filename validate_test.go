package jwtpass_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/yylego/jwtpass"
	"github.com/yylego/rese"
)

func TestGate_Validate(t *testing.T) {
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, rese.A1(jwtpass.NewPrivatePem(jwtpass.AlgEdDSA)), 5*time.Minute))
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:        "demo-site",
		Alg:        jwtpass.AlgEdDSA,
		PublicPems: [][]byte{rese.A1(mint.PublicPem())},
	}))
	validated := gate.Validate(jwtpass.Reject401)(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		pass, ok := jwtpass.FromContext(req.Context())
		require.True(t, ok)
		_, err := w.Write([]byte("hello " + pass.Account.Name))
		require.NoError(t, err)
	}))

	t.Run("case-1", func(t *testing.T) {
		signed, err := mint.Sign("demo-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+signed.Token)
		recorder := httptest.NewRecorder()
		validated.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Equal(t, "hello alice", recorder.Body.String())
	})

	// The person visiting has not signed in
	// 访客还没有登录
	t.Run("case-2", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		validated.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, http.StatusUnauthorized, recorder.Code)
		require.Equal(t, "Bearer", recorder.Header().Get("WWW-Authenticate"))
	})

	// The pass was signed to a different app
	// 通行证是签给别的应用的
	t.Run("case-3", func(t *testing.T) {
		signed, err := mint.Sign("different-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+signed.Token)
		recorder := httptest.NewRecorder()
		validated.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusUnauthorized, recorder.Code)
		require.Equal(t, `Bearer error="invalid_token"`, recorder.Header().Get("WWW-Authenticate"))
	})
}

func TestGate_ValidateOrGuest(t *testing.T) {
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, rese.A1(jwtpass.NewPrivatePem(jwtpass.AlgEdDSA)), 5*time.Minute))
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:        "demo-site",
		Alg:        jwtpass.AlgEdDSA,
		PublicPems: [][]byte{rese.A1(mint.PublicPem())},
	}))
	validated := gate.ValidateOrGuest(jwtpass.Reject401)(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name := "guest"
		if pass, ok := jwtpass.FromContext(req.Context()); ok {
			name = pass.Account.Name
		}
		_, err := w.Write([]byte("hello " + name))
		require.NoError(t, err)
	}))

	t.Run("case-1", func(t *testing.T) {
		signed, err := mint.Sign("demo-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+signed.Token)
		recorder := httptest.NewRecorder()
		validated.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Equal(t, "hello alice", recorder.Body.String())
	})

	// A guest is visiting
	// 来的是游客
	t.Run("case-2", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		validated.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Equal(t, "hello guest", recorder.Body.String())
	})

	// A bad pass is rejected, it does not turn into a guest
	// 无效的通行证照样拒绝，不会当成游客
	t.Run("case-3", func(t *testing.T) {
		signed, err := mint.Sign("different-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+signed.Token)
		recorder := httptest.NewRecorder()
		validated.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusUnauthorized, recorder.Code)
	})
}

func TestTokenFromRequest(t *testing.T) {
	t.Run("case-1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer demo-key-1001")
		token, err := jwtpass.TokenFromRequest(req)
		require.NoError(t, err)
		require.Equal(t, "demo-key-1001", token)
	})

	// A guest is visiting
	// 来的是游客
	t.Run("case-2", func(t *testing.T) {
		_, err := jwtpass.TokenFromRequest(httptest.NewRequest(http.MethodGet, "/", nil))
		require.ErrorIs(t, err, jwtpass.ErrNoToken)
	})
}
