package jwtpass

import (
	"crypto"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
)

// clockSkew is the time difference tolerated between the issuing site and the app
// clockSkew 是签发站点和应用之间容许的时钟误差
const clockSkew = 30 * time.Second

// Trust names a site whose passes the app accepts, with the public key to check them
// Trust 写明应用接受哪个站点签发的通行证，以及核验用的公钥
type Trust struct {
	Iss       string // Name of the issuing site, the same as the iss given to NewMint // 签发站点的名字，跟传给 NewMint 的 iss 一致
	PublicPem []byte // PKIX "PUBLIC KEY" PEM block, see Mint.PublicPem // PKIX 格式的 "PUBLIC KEY" PEM，见 Mint.PublicPem
}

// Gate validates passes, it runs in each app and needs public keys alone
// A Gate is safe to use from multiple goroutines
//
// Gate 核验通行证，运行在各个应用里，只需要公钥
// 可以在多个协程里同时使用
type Gate struct {
	jwtParse *jwt.Parser
	keySets  map[keySetName][]jwt.VerificationKey
}

// keySetName ties each key to one site and one signing method, so a token cannot choose a method the key was not made to use
// keySetName 把每把公钥绑定到一个站点和一种签名算法，令牌不能自己挑一种这把公钥不该用的算法
type keySetName struct {
	iss string
	alg string
}

// NewGate creates a Gate, aud is the name of this app, the same as the aud given to Mint.Sign
// To replace a key with no downtime, list the site twice, once with each key, and drop the old one when its passes have expired
//
// NewGate 创建 Gate，aud 是这个应用的名字，跟传给 Mint.Sign 的 aud 一致
// 要不停机更换密钥，就把同一个站点列两次，新旧公钥各一次，等旧通行证全部到期再去掉旧的
func NewGate(aud string, trusts ...Trust) (*Gate, error) {
	if strings.TrimSpace(aud) == "" {
		return nil, errors.New("aud is blank")
	}
	if len(trusts) == 0 {
		return nil, errors.New("no trusts given, need at least one")
	}
	keySets := make(map[keySetName][]jwt.VerificationKey)
	for _, trust := range trusts {
		if strings.TrimSpace(trust.Iss) == "" {
			return nil, errors.New("iss is blank")
		}
		public, method, err := parsePublicPem(trust.PublicPem)
		if err != nil {
			return nil, errors.WithMessagef(err, "parse public pem of iss %q is wrong", trust.Iss)
		}
		name := keySetName{
			iss: trust.Iss,
			alg: method.Alg(),
		}
		for _, known := range keySets[name] {
			// Both ed25519.PublicKey and *rsa.PublicKey have this method
			// ed25519.PublicKey 和 *rsa.PublicKey 都有这个方法
			if known.(interface{ Equal(x crypto.PublicKey) bool }).Equal(public) {
				return nil, errors.Errorf("iss %q has the same public key twice", trust.Iss)
			}
		}
		keySets[name] = append(keySets[name], public)
	}
	return &Gate{
		jwtParse: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg(), jwt.SigningMethodRS256.Alg()}),
			jwt.WithAudience(aud),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithLeeway(clockSkew),
		),
		keySets: keySets,
	}, nil
}

// Check checks a token, both its signature and its claims, and gives what it says
// The error wraps the one from golang-jwt, use errors.Is with jwt.ErrTokenExpired and the like to distinguish the cases
//
// Check 核验令牌的签名和内容，返回它说明的内容
// 返回的错误里包着 golang-jwt 的错误，用 errors.Is 配合 jwt.ErrTokenExpired 这类值区分情况
func (g *Gate) Check(token string) (*Pass, error) {
	claims := &passClaims{}
	if _, err := g.jwtParse.ParseWithClaims(token, claims, func(parsed *jwt.Token) (any, error) {
		// The iss is not proven yet, it just picks the keys here, the signature check comes next
		// 这时 iss 还没有得到证实，只用来挑选公钥，接着才验签
		keys, ok := g.keySets[keySetName{
			iss: claims.Issuer,
			alg: parsed.Method.Alg(),
		}]
		if !ok {
			return nil, errors.Errorf("no trusted key matches iss %q with method %s", claims.Issuer, parsed.Method.Alg())
		}
		return jwt.VerificationKeySet{
			Keys: keys,
		}, nil
	}); err != nil {
		return nil, errors.WithMessage(err, "check pass is wrong")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.WithMessage(jwt.ErrTokenInvalidSubject, "check pass is wrong: sub is blank")
	}
	return &Pass{
		Iss: claims.Issuer,
		Account: Account{
			ID:   claims.Subject,
			Name: claims.Name,
		},
		ExpiresAt: claims.ExpiresAt.Time,
	}, nil
}
