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
	fields := req.Header.Values("Authorization")
	if len(fields) == 0 {
		return nil, errors.WithStack(ErrNoToken)
	}
	if len(fields) > 1 {
		return nil, errors.New("request has more than one Authorization field")
	}
	scheme, token, ok := strings.Cut(fields[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, errors.New("Authorization is not in the form of Bearer <token>")
	}
	return g.Check(strings.TrimSpace(token))
}

// Validate gives net/http middleware: requests with a sound pass go on with it in the context, see FromContext, the rest go to onReject
// Kratos accepts it unchanged in `http.Filter`, since both use `func(http.Handler) http.Handler`
// Use Reject401 as onReject, and write a custom one when the app has its own response format
//
// Validate 返回 net/http 中间件：通行证有效的请求带着它继续往下走，用 FromContext 取出，其余交给 onReject
// Kratos 的 `http.Filter` 可以直接使用，两边都是 `func(http.Handler) http.Handler`
// onReject 传 Reject401，应用有自己的回应格式时另写一个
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

// Reject401 responds with 401 and the WWW-Authenticate field of RFC 6750, the cause is not included in the response
// Reject401 按 RFC 6750 回应 401 和 WWW-Authenticate，具体原因不写进回应
func Reject401(w http.ResponseWriter, _ *http.Request, cause error) {
	challenge := `Bearer error="invalid_token"`
	if errors.Is(cause, ErrNoToken) {
		challenge = "Bearer"
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
}
