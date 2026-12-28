package jwtpass_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/yylego/jwtpass"
)

// Apps keep this ID in the database, so the exact outcome must be identical across versions
// 这个标识会存进应用的数据库，所以各版本算出来的结果必须一直不变
func TestPass_UniqueID(t *testing.T) {
	pass1 := &jwtpass.Pass{
		Iss: "site-a",
		Account: jwtpass.Account{
			ID: "1001",
		},
	}
	pass2 := &jwtpass.Pass{
		Iss: "site-b",
		Account: jwtpass.Account{
			ID: "1001",
		},
	}
	require.Equal(t, "61c79fd7ab33227a9c7853cd9da70ab14d3419f543102f67422aeb4106d773b9", pass1.UniqueID())
	require.NotEqual(t, pass1.UniqueID(), pass2.UniqueID())
}

func TestPass_HasExpired(t *testing.T) {
	pass1 := &jwtpass.Pass{
		ExpiresAt: time.Now().Add(time.Minute),
	}
	require.False(t, pass1.HasExpired())

	// Within the tolerance, Gate.Check accepts it too
	// 还在容许误差以内，Gate.Check 同样放行
	pass2 := &jwtpass.Pass{
		ExpiresAt: time.Now().Add(-10 * time.Second),
	}
	require.False(t, pass2.HasExpired())

	pass3 := &jwtpass.Pass{
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	require.True(t, pass3.HasExpired())
}
