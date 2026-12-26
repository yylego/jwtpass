package jwtpass_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"github.com/yylego/jwtpass"
	"github.com/yylego/rese"
)

func newEd25519Pem() []byte {
	_, private := rese.V2(ed25519.GenerateKey(rand.Reader))
	return formatPrivatePem(private)
}

func formatPrivatePem(private crypto.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: rese.A1(x509.MarshalPKCS8PrivateKey(private)),
	})
}

func TestGate_Check(t *testing.T) {
	mint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, newEd25519Pem(), 5*time.Minute))
	gate := rese.P1(jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:       "demo-site",
		Alg:       jwtpass.AlgEdDSA,
		PublicPem: rese.A1(mint.PublicPem()),
	}))

	t.Run("case-1", func(t *testing.T) {
		signed, err := mint.Sign("demo-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		pass, err := gate.Check(signed.Token)
		require.NoError(t, err)
		require.Equal(t, "demo-site", pass.Iss)
		require.Equal(t, jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		}, pass.Account)
		require.True(t, signed.ExpiresAt.Equal(pass.ExpiresAt))
	})

	// A pass made out to a different app is rejected
	// 签给别的应用的通行证不放行
	t.Run("case-2", func(t *testing.T) {
		signed, err := mint.Sign("different-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		_, err = gate.Check(signed.Token)
		require.ErrorIs(t, err, jwt.ErrTokenInvalidAudience)
	})

	// A site that is not in the trust list is rejected
	// 不在信任名单里的站点不放行
	t.Run("case-3", func(t *testing.T) {
		unknown := rese.P1(jwtpass.NewMint("unknown-site", jwtpass.AlgEdDSA, newEd25519Pem(), 5*time.Minute))
		signed, err := unknown.Sign("demo-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		_, err = gate.Check(signed.Token)
		require.ErrorIs(t, err, jwt.ErrTokenUnverifiable)
	})

	// Using the name of a trusted site with a different key is rejected
	// 冒用受信任站点的名字、但用的是另一把密钥，不放行
	t.Run("case-4", func(t *testing.T) {
		faked := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, newEd25519Pem(), 5*time.Minute))
		signed, err := faked.Sign("demo-app", jwtpass.Account{
			ID:   "1001",
			Name: "alice",
		})
		require.NoError(t, err)

		_, err = gate.Check(signed.Token)
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	})
}

// An expired pass is rejected, it is signed with golang-jwt here to put the expiration in the past
// 过期的通行证不放行，这里直接用 golang-jwt 签发，把到期时刻放在过去
func TestGate_Check_Expired(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	gate, err := jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss: "demo-site",
		Alg: jwtpass.AlgEdDSA,
		PublicPem: pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: rese.A1(x509.MarshalPKIXPublicKey(public)),
		}),
	})
	require.NoError(t, err)

	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{
		Issuer:    "demo-site",
		Subject:   "1001",
		Audience:  jwt.ClaimStrings{"demo-app"},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
	}).SignedString(private)
	require.NoError(t, err)

	_, err = gate.Check(token)
	require.ErrorIs(t, err, jwt.ErrTokenExpired)
}

// While a key is being replaced, passes signed with the old one and the new one are both accepted
// 更换密钥期间，新旧两把密钥签的通行证都放行
func TestNewGate_ReplaceKey(t *testing.T) {
	oldMint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, newEd25519Pem(), 5*time.Minute))
	newMint := rese.P1(jwtpass.NewMint("demo-site", jwtpass.AlgEdDSA, newEd25519Pem(), 5*time.Minute))
	gate, err := jwtpass.NewGate(
		"demo-app",
		jwtpass.Trust{
			Iss:       "demo-site",
			Alg:       jwtpass.AlgEdDSA,
			PublicPem: rese.A1(oldMint.PublicPem()),
		},
		jwtpass.Trust{
			Iss:       "demo-site",
			Alg:       jwtpass.AlgEdDSA,
			PublicPem: rese.A1(newMint.PublicPem()),
		},
	)
	require.NoError(t, err)

	oldSigned, err := oldMint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	})
	require.NoError(t, err)
	oldPass, err := gate.Check(oldSigned.Token)
	require.NoError(t, err)

	newSigned, err := newMint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	})
	require.NoError(t, err)
	newPass, err := gate.Check(newSigned.Token)
	require.NoError(t, err)

	// Same site and same account, so replacing the key leaves the ID unchanged
	// 站点和账号都没变，更换密钥不影响这个标识
	require.Equal(t, oldPass.UniqueID(), newPass.UniqueID())
}

func TestNewMint_RSA(t *testing.T) {
	mint, err := jwtpass.NewMint("demo-site", jwtpass.AlgRS256, formatPrivatePem(rese.P1(rsa.GenerateKey(rand.Reader, 2048))), 5*time.Minute)
	require.NoError(t, err)
	gate, err := jwtpass.NewGate("demo-app", jwtpass.Trust{
		Iss:       "demo-site",
		Alg:       jwtpass.AlgRS256,
		PublicPem: rese.A1(mint.PublicPem()),
	})
	require.NoError(t, err)

	signed, err := mint.Sign("demo-app", jwtpass.Account{
		ID:   "1001",
		Name: "alice",
	})
	require.NoError(t, err)
	pass, err := gate.Check(signed.Token)
	require.NoError(t, err)
	require.Equal(t, "1001", pass.Account.ID)
}
