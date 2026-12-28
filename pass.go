// Package jwtpass issues and validates short-lived JWT passes, so the apps of one site know who the visiting account is
// Mint signs passes on the site that owns the accounts, Gate validates them in each app with the public key alone
// No service to run and no network calls: an app holding the public key can validate a pass on its own
//
// Package jwtpass 签发和核验短期有效的 JWT 通行证，让一个站点告诉各个应用来访的账号是谁
// Mint 在拥有账号的站点上签发，Gate 在各个应用里核验，只需要公钥
// 不用部署服务，也不发网络请求：每个应用拿着公钥就能独立核验
package jwtpass

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
)

// Account is the account that a pass speaks about
// Account 是通行证所说明的账号
type Account struct {
	ID   string // Account ID on the issuing site, must not be blank // 账号在签发站点上的 ID，不能为空
	Name string // Name shown on pages, can be blank // 显示用的名字，可以为空
}

// Pass is what a validated token says: which site issued it, which account it speaks about, and when it expires
// Pass 是核验通过的令牌所说的内容：哪个站点签发、说的是哪个账号、几时到期
type Pass struct {
	Iss     string  // Name of the issuing site // 签发站点的名字
	Account Account // Account on that site // 该站点上的账号
	// Moment the pass expires, it can be up to 30 seconds in the past, since Gate.Check tolerates that much clock difference
	// 到期时刻，Gate.Check 容许 30 秒的时钟误差，所以它可能已经过去，最多 30 秒
	ExpiresAt time.Time
}

// UniqueID gives an ID of 64 hex digits that is distinct across sites, made to be the account column in the app's own database
// Two sites can each have an account "1001", so Account.ID alone must not be used to distinguish accounts
// It is computed from Iss and Account.ID, so both must remain unchanged once apps have saved it
// It cannot be turned back into these two, so save them next to it
//
// UniqueID 返回跨站点不重复的 64 位字符标识，适合存进应用自己的数据库当账号列
// 两个站点可能各有一个账号 "1001"，单凭 Account.ID 不能区分账号
// 它由 Iss 和 Account.ID 算出，存进数据库以后，这两样都不能再改
// 从它倒推不出这两样，所以要把它们存在旁边
func (p *Pass) UniqueID() string {
	// JSON quotes the two strings one at a time, so ("ab", "c") and ("a", "bc") remain distinct
	// JSON 给两个字符串各自加上引号，("ab", "c") 和 ("a", "bc") 不会混在一起
	content, err := json.Marshal([2]string{p.Iss, p.Account.ID})
	if err != nil {
		panic(errors.WithMessage(err, "encode pass unique id is wrong"))
	}
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// HasExpired reports if the pass has expired, with the same tolerance on clock differences as Gate.Check
// Use it on connections that outlive one request, such as WebSocket: comparing ExpiresAt with the clock has no tolerance, so it can drop a pass that Check has just accepted
//
// HasExpired 判断通行证是否已经到期，容许的时钟误差跟 Gate.Check 一致
// 用在 WebSocket 这类比单次请求更久的连接上：直接拿 ExpiresAt 比时间没有容许误差，会把 Check 刚放行的通行证当成到期
func (p *Pass) HasExpired() bool {
	return !time.Now().Before(p.ExpiresAt.Add(clockSkew))
}

// passClaims is the JWT payload that both Mint and Gate use
// passClaims 是 Mint 和 Gate 共用的 JWT 内容
type passClaims struct {
	jwt.RegisteredClaims
	Name string `json:"name,omitempty"`
}

type passInContext struct{}

// NewContext returns a context that carries the pass
// Validate does this on its own. Use it when the app checks the token itself, such as in a WebSocket, so the code that comes next can use FromContext too
//
// NewContext 返回带着通行证的 context
// Validate 已经替你做好这一步。自己核验令牌时（如 WebSocket）使用它，后面的代码就同样能用 FromContext 取出
func NewContext(ctx context.Context, pass *Pass) context.Context {
	return context.WithValue(ctx, passInContext{}, pass)
}

// FromContext takes the pass that Validate and NewContext put in, ok is false when there is none, as with a guest
// FromContext 取出 Validate 或 NewContext 放进去的通行证，没有时（如来的是游客）ok 为 false
func FromContext(ctx context.Context) (pass *Pass, ok bool) {
	pass, ok = ctx.Value(passInContext{}).(*Pass)
	return pass, ok && pass != nil
}
