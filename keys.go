package jwtpass

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
)

// Alg is the signing method of a site, named the same as the "alg" in JWT
// Each site states the one it uses, on both sides, and the key must match it
//
// Alg 是一个站点的签名算法，名字跟 JWT 里的 "alg" 一致
// 每个站点写明自己用的是哪一种，签发和核验两边都要写，密钥必须跟它对得上
type Alg string

const (
	AlgEdDSA Alg = "EdDSA" // Ed25519 keys, the recommended choice // Ed25519 密钥，推荐使用
	AlgRS256 Alg = "RS256" // RSA keys of 2048 bits and up // 2048 位以上的 RSA 密钥
)

// minRsaBits is the RSA size that RFC 7518 requires at minimum on RS256
// minRsaBits 是 RFC 7518 对 RS256 要求的最小 RSA 位数
const minRsaBits = 2048

// parsePrivatePem reads the private key, and checks that it matches alg
// parsePrivatePem 读取私钥，并核对它跟 alg 对得上
func parsePrivatePem(alg Alg, content []byte) (crypto.Signer, jwt.SigningMethod, error) {
	pkcs8Bytes, err := decodePem(content, "PRIVATE KEY")
	if err != nil {
		return nil, nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8Bytes)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	signing, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, nil, errors.Errorf("%T cannot sign, use Ed25519 or RSA", parsed)
	}
	method, err := resolveMethod(alg, signing.Public())
	if err != nil {
		return nil, nil, err
	}
	return signing, method, nil
}

// parsePublicPem reads the public key, and checks that it matches alg
// parsePublicPem 读取公钥，并核对它跟 alg 对得上
func parsePublicPem(alg Alg, content []byte) (crypto.PublicKey, error) {
	pkixBytes, err := decodePem(content, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	public, err := x509.ParsePKIXPublicKey(pkixBytes)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if _, err := resolveMethod(alg, public); err != nil {
		return nil, err
	}
	return public, nil
}

func formatPublicPem(public crypto.PublicKey) ([]byte, error) {
	pkixBytes, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pkixBytes,
	}), nil
}

// decodePem takes a single PEM block of the given type, and rejects content past it, which would otherwise go unused
// decodePem 只接受一个指定类型的 PEM 块，后面还有内容就报错，否则那部分会被悄悄丢掉
func decodePem(content []byte, blockType string) ([]byte, error) {
	block, rest := pem.Decode(content)
	if block == nil {
		return nil, errors.New("not in PEM format")
	}
	if block.Type != blockType {
		return nil, errors.Errorf("PEM block is %q, need %q", block.Type, blockType)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("PEM has content past the first block, need a single block")
	}
	return block.Bytes, nil
}

func resolveMethod(alg Alg, public crypto.PublicKey) (jwt.SigningMethod, error) {
	switch alg {
	case AlgEdDSA:
		if _, ok := public.(ed25519.PublicKey); !ok {
			return nil, errors.Errorf("alg %s needs an Ed25519 key, got %T", alg, public)
		}
		return jwt.SigningMethodEdDSA, nil
	case AlgRS256:
		rsaPublic, ok := public.(*rsa.PublicKey)
		if !ok {
			return nil, errors.Errorf("alg %s needs an RSA key, got %T", alg, public)
		}
		if rsaPublic.N.BitLen() < minRsaBits {
			return nil, errors.Errorf("RSA key has %d bits, need %d at minimum", rsaPublic.N.BitLen(), minRsaBits)
		}
		return jwt.SigningMethodRS256, nil
	case "":
		return nil, errors.Errorf("alg is blank, must be one of [%s, %s]", AlgEdDSA, AlgRS256)
	default:
		return nil, errors.Errorf("alg %q is not supported, must be one of [%s, %s]", string(alg), AlgEdDSA, AlgRS256)
	}
}
