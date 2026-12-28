package jwtpass

import (
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
)

// clockSkew is the time difference tolerated between the issuing site and the app
// clockSkew 是签发站点和应用之间容许的时钟误差
const clockSkew = 30 * time.Second

// Trust names a site whose passes the app accepts, with the public keys to check them
// Trust 写明应用接受哪个站点签发的通行证，以及核验用的公钥
type Trust struct {
	Iss        string   // Name of the issuing site, the same as the iss given to NewMint // 签发站点的名字，跟传给 NewMint 的 iss 一致
	Alg        Alg      // Signing method of that site, the same as the alg given to NewMint // 该站点的签名算法，跟传给 NewMint 的 alg 一致
	PublicPems [][]byte // One PKIX "PUBLIC KEY" PEM block, see Mint.PublicPem. Two of them while the key is being replaced, the old and the new // 平时放一个 PKIX 格式的 "PUBLIC KEY" PEM，见 Mint.PublicPem，更换密钥期间新旧各放一个
}

// Gate validates passes, it runs in each app and needs public keys alone
// A Gate is safe to use from multiple goroutines
//
// Gate 核验通行证，运行在各个应用里，只需要公钥
// 可以在多个协程里同时使用
type Gate struct {
	aud      string
	jwtParse *jwt.Parser
	sites    map[string]*siteKeys
}

// siteKeys holds the one signing method of a site and its public keys, so a token cannot choose a method on its own
// siteKeys 是一个站点唯一的签名算法和它的公钥，令牌不能自己挑算法
type siteKeys struct {
	alg  Alg
	keys []jwt.VerificationKey
}

// NewGate creates a Gate, aud is the name of this app, the same as the aud given to Mint.Sign
// With no trusts the Gate rejects each pass, so an app open to guests can start before a site is connected
// Different sites can use different signing methods, while each site uses just one
// Listing the same iss twice is rejected: two sites sharing a name would mix up the accounts of both
// To replace a key with no downtime, put both the old and the new one in PublicPems, and drop the old one when its passes have expired
//
// NewGate 创建 Gate，aud 是这个应用的名字，跟传给 Mint.Sign 的 aud 一致
// 一个站点都不写时，任何通行证都不放行，对游客开放的应用在接入站点之前就能启动
// 不同站点可以用不同的签名算法，同一个站点只用一种
// 同一个 iss 列两次会报错：两个站点共用一个名字，账号就会混在一起
// 要不停机更换密钥，就把新旧公钥都放进 PublicPems，等旧通行证全部到期再去掉旧的
func NewGate(aud string, trusts ...Trust) (*Gate, error) {
	if strings.TrimSpace(aud) == "" {
		return nil, errors.New("aud is blank")
	}
	sites := make(map[string]*siteKeys)
	for _, trust := range trusts {
		if strings.TrimSpace(trust.Iss) == "" {
			return nil, errors.New("iss is blank")
		}
		if _, ok := sites[trust.Iss]; ok {
			return nil, errors.Errorf("iss %q is listed twice, give each site its own name, and put the keys of one site in one PublicPems", trust.Iss)
		}
		keys, err := parsePublicPems(trust.Alg, trust.PublicPems)
		if err != nil {
			return nil, errors.WithMessagef(err, "parse public pems of iss %q is wrong", trust.Iss)
		}
		sites[trust.Iss] = &siteKeys{
			alg:  trust.Alg,
			keys: keys,
		}
	}
	return &Gate{
		aud: aud,
		jwtParse: jwt.NewParser(
			jwt.WithValidMethods([]string{string(AlgEdDSA), string(AlgRS256)}),
			jwt.WithAudience(aud),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithLeeway(clockSkew),
		),
		sites: sites,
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
		site, ok := g.sites[claims.Issuer]
		if !ok {
			return nil, errors.Errorf("iss %q is not trusted", claims.Issuer)
		}
		if parsed.Method.Alg() != string(site.alg) {
			return nil, errors.Errorf("iss %q uses %s, the token is signed with %s", claims.Issuer, site.alg, parsed.Method.Alg())
		}
		return jwt.VerificationKeySet{
			Keys: site.keys,
		}, nil
	}); err != nil {
		if errors.Is(err, jwt.ErrTokenInvalidAudience) {
			// In most cases the two sides are configured with different names, so state both, golang-jwt states none
			// 多半是两边的配置没对上，所以把两边的名字都写出来，golang-jwt 的报错里没有
			return nil, errors.WithMessagef(err, "check pass is wrong: iss %q made it out to %q, this app is %q", claims.Issuer, []string(claims.Audience), g.aud)
		}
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
