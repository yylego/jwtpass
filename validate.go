package jwtpass

import (
	"net/http"
	"strings"

	"github.com/pkg/errors"
)

// ErrNoToken means the request comes with no Authorization field, the person visiting has not signed in
// ErrNoToken 表示请求没有带 Authorization，访客还没有登录
var ErrNoToken = errors.New("request has no Authorization token")

// CheckRequest checks the token in `Authorization: Bearer <token>`
// Gives ErrNoToken when the field is absent, so an app open to guests can distinguish them from a bad pass
//
// CheckRequest 核验 `Authorization: Bearer <token>` 里的令牌
// 没有这个字段时返回 ErrNoToken，对游客开放的应用可以据此区分游客和无效的通行证
func (g *Gate) CheckRequest(req *http.Request) (*Pass, error) {
	token, err := TokenFromRequest(req)
	if err != nil {
		return nil, err
	}
	return g.Check(token)
}

// TokenFromRequest takes the token out of `Authorization: Bearer <token>`, it does not check the token
// Use it when the same field carries passes and some different kind of token, such as API keys: look at the token first, then hand passes to Gate.Check
// Gives ErrNoToken when the field is absent
//
// TokenFromRequest 取出 `Authorization: Bearer <token>` 里的令牌，不做核验
// 同一个字段既带通行证又带别的令牌（如 API 密钥）时使用：先看令牌是哪一种，是通行证再交给 Gate.Check
// 没有这个字段时返回 ErrNoToken
func TokenFromRequest(req *http.Request) (string, error) {
	fields := req.Header.Values("Authorization")
	if len(fields) == 0 {
		return "", errors.WithStack(ErrNoToken)
	}
	if len(fields) > 1 {
		return "", errors.New("request has more than one Authorization field")
	}
	scheme, token, ok := strings.Cut(fields[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errors.New("Authorization is not in the form of Bearer <token>")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("Authorization has no token next to Bearer")
	}
	return token, nil
}

// Validate gives net/http middleware: requests with a sound pass go on with it in the context, see FromContext, the rest go to onReject
// Kratos accepts it unchanged in `http.Filter`, since both use `func(http.Handler) http.Handler`
// Use Reject401 as onReject, and write a custom one when the app has its own response format
//
// Validate 返回 net/http 中间件：通行证有效的请求带着它继续往下走，用 FromContext 取出，其余交给 onReject
// Kratos 的 `http.Filter` 可以直接使用，两边都是 `func(http.Handler) http.Handler`
// onReject 传 Reject401，如果应用有自己的回应格式，就另写一个
func (g *Gate) Validate(onReject func(w http.ResponseWriter, req *http.Request, cause error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			pass, err := g.CheckRequest(req)
			if err != nil {
				onReject(w, req, err)
				return
			}
			next.ServeHTTP(w, req.WithContext(NewContext(req.Context(), pass)))
		})
	}
}

// ValidateOrGuest is Validate that lets guests in too: a request with no Authorization goes on, and FromContext gives ok as false
// A bad pass goes to onReject as before, so someone whose pass has expired gets a new one, and does not become a guest with no notice
//
// ValidateOrGuest 跟 Validate 一样，但游客也能进：没有带 Authorization 的请求继续往下走，FromContext 返回的 ok 为 false
// 无效的通行证仍交给 onReject，这样通行证过期的人会去换新的，不会悄悄变成游客
func (g *Gate) ValidateOrGuest(onReject func(w http.ResponseWriter, req *http.Request, cause error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return g.Validate(func(w http.ResponseWriter, req *http.Request, cause error) {
			if errors.Is(cause, ErrNoToken) {
				next.ServeHTTP(w, req)
				return
			}
			onReject(w, req, cause)
		})(next)
	}
}

// Reject401 responds with 401 and the WWW-Authenticate field of RFC 6750
// The cause is not in the response and not in the logs. To see it, write an onReject that logs the cause and then invokes Reject401
//
// Reject401 按 RFC 6750 回应 401 和 WWW-Authenticate
// 具体原因不写进回应，也不写日志。想看到原因，就自己写一个 onReject，先记下 cause 再调用 Reject401
func Reject401(w http.ResponseWriter, _ *http.Request, cause error) {
	challenge := `Bearer error="invalid_token"`
	if errors.Is(cause, ErrNoToken) {
		challenge = "Bearer"
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
}
