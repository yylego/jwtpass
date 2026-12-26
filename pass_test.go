package jwtpass_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yylego/jwtpass"
)

// Apps keep this ID in the database, so the exact outcome must be identical across versions
// 应用会把这个标识存进数据库，所以各版本算出来的结果必须一直不变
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
