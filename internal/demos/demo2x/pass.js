// createPassStore holds the pass of one app and renews it when a request needs it, with no timers
// endpoint is where the site hands out passes, onAccountChange runs once a different account has signed in
// When the site is on a different origin, add credentials: 'include' to the first fetch
//
// createPassStore 保管一个应用的通行证，发请求时顺便换新，不用定时器
// endpoint 是站点发通行证的地址，onAccountChange 在换了账号登录时执行
// 站点跟网页不同源时，给第一个 fetch 加上 credentials: 'include'
export function createPassStore(endpoint, onAccountChange) {
  let pass = null;
  let pending = null; // The request in progress, those that need a pass meanwhile share it // 正在进行的换证，同时要用的共用这一次
  let round = 0; // Goes up when the account changes, results from a past round are discarded // 换了账号就加一，之前发出的结果作废

  async function requestPass() {
    const started = round;
    const sentAt = Date.now();
    const resp = await fetch(endpoint, {
      method: "POST",
      signal: AbortSignal.timeout(10_000),
    });
    if (!resp.ok) throw new Error(`cannot get a pass, status ${resp.status}`);
    const { token, expiresIn, uniqueId } = await resp.json();
    if (started !== round)
      throw new Error("the account has signed out, this pass is discarded");
    const changed = pass !== null && pass.uniqueId !== uniqueId;
    pass = {
      token,
      uniqueId,
      renewAt: sentAt + expiresIn * 800,
      expiresAt: sentAt + expiresIn * 1000,
    };
    if (changed) {
      round++;
      onAccountChange();
      throw new Error("a different account has signed in");
    }
    return token;
  }

  function renew() {
    if (pending === null) {
      const current = requestPass().finally(() => {
        if (pending === current) pending = null;
      });
      pending = current;
    }
    return pending;
  }

  // getToken gives a token that has not expired. In the last fifth of its lifetime a new one is requested in the background
  // getToken 返回没有过期的令牌。有效期只剩最后五分之一时，在后台换新的，手里这张接着用
  async function getToken() {
    if (pass === null || Date.now() >= pass.expiresAt) return renew();
    if (Date.now() >= pass.renewAt)
      renew().catch((cause) =>
        console.warn("keep using the current pass:", cause),
      );
    return pass.token;
  }

  // send works as fetch does, with the pass attached. On a 401 it gets a new pass and sends once more, a second 401 goes to the page
  // send 跟 fetch 用法一样，自动带上通行证。收到 401 就换一张再发一次，第二次仍是 401 就交给页面处理
  async function send(address, options = {}) {
    const attempt = (token) => {
      const headers = new Headers(options.headers);
      headers.set("Authorization", `Bearer ${token}`);
      return fetch(address, { ...options, headers });
    };
    const token = await getToken();
    const started = round;
    const resp = await attempt(token);
    if (resp.status !== 401 || started !== round) return resp;
    return attempt(await renew());
  }

  // drop forgets the pass, use it when the person signs out
  // drop 丢掉通行证，退出登录时调用
  function drop() {
    round++;
    pass = null;
    pending = null;
  }

  return { getToken, send, drop };
}
