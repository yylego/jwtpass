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

// minRsaBits is the RSA size that RFC 7518 requires at minimum on RS256
// minRsaBits 是 RFC 7518 对 RS256 要求的最小 RSA 位数
const minRsaBits = 2048

// parsePrivatePem reads the private key, and picks the one signing method that goes with it
// parsePrivatePem 读取私钥，并选出跟它配套的唯一签名算法
func parsePrivatePem(content []byte) (crypto.Signer, jwt.SigningMethod, error) {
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
	method, err := resolveMethod(signing.Public())
	if err != nil {
		return nil, nil, err
	}
	return signing, method, nil
}

// parsePublicPem reads the public key, and picks the one signing method that goes with it
// parsePublicPem 读取公钥，并选出跟它配套的唯一签名算法
func parsePublicPem(content []byte) (crypto.PublicKey, jwt.SigningMethod, error) {
	pkixBytes, err := decodePem(content, "PUBLIC KEY")
	if err != nil {
		return nil, nil, err
	}
	public, err := x509.ParsePKIXPublicKey(pkixBytes)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	method, err := resolveMethod(public)
	if err != nil {
		return nil, nil, err
	}
	return public, method, nil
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

func resolveMethod(public crypto.PublicKey) (jwt.SigningMethod, error) {
	switch public := public.(type) {
	case ed25519.PublicKey:
		return jwt.SigningMethodEdDSA, nil
	case *rsa.PublicKey:
		if public.N.BitLen() < minRsaBits {
			return nil, errors.Errorf("RSA key has %d bits, need %d at minimum", public.N.BitLen(), minRsaBits)
		}
		return jwt.SigningMethodRS256, nil
	default:
		return nil, errors.Errorf("%T is not supported, use Ed25519 or RSA", public)
	}
}
