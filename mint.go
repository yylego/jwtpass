package jwtpass

import (
	"crypto"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
)

// Mint signs passes, it runs on the site that owns the accounts and holds the private key
// A Mint is safe to use from multiple goroutines
//
// Mint 签发通行证，运行在拥有账号的站点上，保管私钥
// 可以在多个协程里同时使用
type Mint struct {
	iss      string
	signing  crypto.Signer
	method   jwt.SigningMethod
	lifetime time.Duration
}

// NewMint creates a Mint
// iss is the name of this site, apps use it to look up the public key
// alg states the signing method of this site, one of the Alg constants, apps state the same one in Trust
// privatePem is a PKCS#8 "PRIVATE KEY" PEM block, the key must match alg
// lifetime is how long each pass lasts, 5 minutes is a sound choice: a signed pass cannot be taken back before it expires
//
// NewMint 创建 Mint
// iss 是这个站点的名字，应用靠它找到对应的公钥
// alg 写明这个站点用哪种签名算法，AlgEdDSA 或 AlgRS256，应用在 Trust 里写同一种
// privatePem 是 PKCS#8 格式的 "PRIVATE KEY" PEM，密钥必须跟 alg 对得上
// lifetime 是每张通行证的有效时长，建议 5 分钟：签出去的通行证在到期前收不回来
func NewMint(iss string, alg Alg, privatePem []byte, lifetime time.Duration) (*Mint, error) {
	if strings.TrimSpace(iss) == "" {
		return nil, errors.New("iss is blank")
	}
	if lifetime < time.Second {
		return nil, errors.Errorf("lifetime %s is less than one second", lifetime)
	}
	signing, method, err := parsePrivatePem(alg, privatePem)
	if err != nil {
		return nil, errors.WithMessage(err, "parse private pem is wrong")
	}
	return &Mint{
		iss:      iss,
		signing:  signing,
		method:   method,
		lifetime: lifetime,
	}, nil
}

// SignedPass is a signed token with its expiration, send both to the web page so it can request a new one in time
// SignedPass 是签好的令牌和到期时刻，两样都发给网页，让它在到期前换新的
type SignedPass struct {
	Token     string
	ExpiresAt time.Time
}

// Sign issues a pass that says the account is visiting the app named aud
// Sign it on the backend once the account has signed in, and take the account from the session, not from the request
//
// Sign 签发一张通行证，说明这个账号要访问名为 aud 的应用
// 在账号登录以后由服务端签发，账号取自登录会话，不取自请求参数
func (m *Mint) Sign(aud string, account Account) (*SignedPass, error) {
	if strings.TrimSpace(aud) == "" {
		return nil, errors.New("aud is blank")
	}
	if strings.TrimSpace(account.ID) == "" {
		return nil, errors.New("account ID is blank")
	}
	// JSON turns each broken byte into the same U+FFFD, two distinct account IDs could end up as one
	// JSON 会把每个损坏的字节都换成同一个 U+FFFD，两个不同的账号 ID 可能变成同一个
	if !utf8.ValidString(account.ID) {
		return nil, errors.Errorf("account ID %q is not UTF-8", account.ID)
	}
	now := time.Now()
	expiresAt := jwt.NewNumericDate(now.Add(m.lifetime))
	token, err := jwt.NewWithClaims(m.method, passClaims{
		Issuer:    m.iss,
		Subject:   account.ID,
		Audience:  jwt.ClaimStrings{aud},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: expiresAt,
		Name:      account.Name,
	}).SignedString(m.signing)
	if err != nil {
		return nil, errors.WithMessage(err, "sign pass is wrong")
	}
	return &SignedPass{
		Token:     token,
		ExpiresAt: expiresAt.Time,
	}, nil
}

// PublicPem gives the public half of the key, hand it to the apps to put in Trust
// PublicPem 返回密钥的公钥部分，交给各个应用填进 Trust
func (m *Mint) PublicPem() ([]byte, error) {
	return formatPublicPem(m.signing.Public())
}
