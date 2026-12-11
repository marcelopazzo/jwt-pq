// Interop checks for the composite ML-DSA algorithms of
// draft-ietf-jose-pq-composite-sigs-07 against github.com/jwx-go/compsig,
// an independent Go implementation for github.com/lestrrat-go/jwx. Its
// ML-DSA comes from filippo.io/mldsa, not liboqs.
//
//	go run . issue  <dir>   generate keys and issue one JWT per algorithm
//	go run . verify <dir>   verify the JWTs that jwt-pq issued
package main

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// The algorithms of revision 07, in the order the draft lists them.
var algorithms = []jwa.SignatureAlgorithm{
	compsig.MLDSA44ES256(),
	compsig.MLDSA65ES256(),
	compsig.MLDSA65ES384(),
	compsig.MLDSA87ES384(),
	compsig.MLDSA44Ed25519(),
}

// One file per algorithm, written by the issuing side and read by the
// verifying side. ruby_composite_issue.rb and ruby_composite_verify.rb
// use the same shape.
type interopCase struct {
	Alg        string         `json:"alg"`
	JWK        map[string]any `json:"jwk"`
	PrivateJWK map[string]any `json:"privateJwk"`
	Thumbprint string         `json:"thumbprint"`
	Claims     map[string]any `json:"claims"`
	Token      string         `json:"token"`
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: go run . issue|verify <dir>")
	}
	switch os.Args[1] {
	case "issue":
		issue(os.Args[2])
	case "verify":
		verify(os.Args[2])
	default:
		fail("unknown mode %q", os.Args[1])
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func check(err error, format string, args ...any) {
	if err != nil {
		fail(format+": %v", append(args, err)...)
	}
}

func casePath(dir string, alg jwa.SignatureAlgorithm) string {
	return filepath.Join(dir, alg.String()+".composite.json")
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func thumbprint(key jwk.Key) string {
	tp, err := key.Thumbprint(crypto.SHA256)
	check(err, "thumbprint")
	return b64(tp)
}

// asMap renders a jwk.Key as the JSON object the other side reads.
func asMap(key jwk.Key) map[string]any {
	data, err := json.Marshal(key)
	check(err, "marshal JWK")
	var out map[string]any
	check(json.Unmarshal(data, &out), "unmarshal JWK")
	return out
}

func parseJWK(m map[string]any) jwk.Key {
	data, err := json.Marshal(m)
	check(err, "marshal JWK")
	key, err := jwk.ParseKey(data)
	check(err, "parse JWK %s", data)
	return key
}

func issue(dir string) {
	check(os.MkdirAll(dir, 0o755), "mkdir")
	for _, alg := range algorithms {
		raw, err := compsig.GenerateKey(alg)
		check(err, "%s: generate", alg)
		priv, err := jwk.Import[jwk.Key](raw)
		check(err, "%s: import private key", alg)
		pub, err := priv.PublicKey()
		check(err, "%s: public key", alg)
		kid := thumbprint(pub)
		check(priv.Set(jwk.KeyIDKey, kid), "%s: set kid", alg)
		check(pub.Set(jwk.KeyIDKey, kid), "%s: set kid", alg)

		exp := time.Now().Add(10 * time.Minute).Truncate(time.Second)
		tok, err := jwt.NewBuilder().Issuer("compsig").Subject("interop-" + alg.String()).Expiration(exp).Build()
		check(err, "%s: build token", alg)
		signed, err := jwt.Sign(tok, jwt.WithKey(alg, priv))
		check(err, "%s: sign", alg)

		// Self-check before handing the token over.
		_, err = jwt.Parse(signed, jwt.WithKey(alg, pub))
		check(err, "%s: self-verify", alg)

		out := interopCase{
			Alg: alg.String(), JWK: asMap(pub), PrivateJWK: asMap(priv), Thumbprint: kid,
			Claims: map[string]any{"iss": "compsig", "sub": "interop-" + alg.String(), "exp": exp.Unix()},
			Token:  string(signed),
		}
		data, err := json.MarshalIndent(out, "", "  ")
		check(err, "%s: marshal case", alg)
		check(os.WriteFile(casePath(dir, alg), data, 0o644), "%s: write case", alg)
		fmt.Printf("Go issued a %s token: %d bytes, kid=%s\n", alg, len(signed), kid)
	}
	fmt.Printf("Go self-verify: OK (%s/)\n", dir)
}

func readCase(dir string, alg jwa.SignatureAlgorithm) interopCase {
	data, err := os.ReadFile(casePath(dir, alg))
	check(err, "%s: read case", alg)
	var c interopCase
	check(json.Unmarshal(data, &c), "%s: parse case", alg)
	return c
}

// Swap the payload for another one, keeping the header and signature.
func tamper(token string) string {
	parts := bytes.Split([]byte(token), []byte("."))
	forged, _ := json.Marshal(map[string]any{"sub": "attacker", "exp": time.Now().Add(10 * time.Minute).Unix()})
	return string(parts[0]) + "." + b64(forged) + "." + string(parts[2])
}

// True only if the token got as far as the signature check and failed
// it (jws.VerificationError; jws.VerifyError also covers parsing and
// setup). A token that passes returns false; any other error ends the
// run, so a negative case cannot pass for an unrelated reason.
func rejected(token string, alg jwa.SignatureAlgorithm, key jwk.Key) bool {
	_, err := jws.Verify([]byte(token), jws.WithKey(alg, key))
	if err == nil {
		return false
	}
	if errors.Is(err, jws.VerificationError()) {
		return true
	}
	fail("%s: unexpected error: %v", alg, err)
	return false
}

func verify(dir string) {
	cases := make(map[jwa.SignatureAlgorithm]interopCase, len(algorithms))
	for _, alg := range algorithms {
		cases[alg] = readCase(dir, alg)
	}

	for _, alg := range algorithms {
		c := cases[alg]
		if c.JWK["kty"] != "AKP" || c.JWK["alg"] != alg.String() {
			fail("%s: JWK has kty=%v alg=%v", alg, c.JWK["kty"], c.JWK["alg"])
		}
		if _, ok := c.JWK["priv"]; ok {
			fail("%s: public JWK carries a priv member", alg)
		}
		pub := parseJWK(c.JWK)
		if _, err := jwk.Export[*compsig.PublicKey](pub); err != nil {
			fail("%s: JWK is not a compsig public key: %v", alg, err)
		}

		tok, err := jwt.Parse([]byte(c.Token), jwt.WithKey(alg, pub))
		check(err, "%s: verify jwt-pq's token", alg)
		msg, err := jws.Parse([]byte(c.Token))
		check(err, "%s: parse header", alg)
		header := msg.Signatures()[0].ProtectedHeaders()
		kid, _ := header.KeyID()
		fmt.Printf("Go verified a Ruby-issued %s token: %d bytes, kid=%s\n", alg, len(c.Token), kid)

		if hdrAlg, _ := header.Algorithm(); hdrAlg.String() != alg.String() {
			fail("%s: header alg is %s", alg, hdrAlg)
		}
		if iss, _ := tok.Issuer(); iss != "jwt-pq" {
			fail("%s: token was not issued by jwt-pq (iss=%s)", alg, iss)
		}
		if sub, _ := tok.Subject(); sub != c.Claims["sub"] {
			fail("%s: sub is %q, expected %v", alg, sub, c.Claims["sub"])
		}
		if exp, _ := tok.Expiration(); float64(exp.Unix()) != c.Claims["exp"] {
			fail("%s: exp is %d, expected %v", alg, exp.Unix(), c.Claims["exp"])
		}

		if tp := thumbprint(pub); tp != c.Thumbprint {
			fail("%s: thumbprint %s differs from jwt-pq's %s", alg, tp, c.Thumbprint)
		}
		if kid != c.Thumbprint {
			fail("%s: kid header is not the thumbprint", alg)
		}

		if !rejected(tamper(c.Token), alg, pub) {
			fail("%s: tampered token was accepted", alg)
		}
		for _, other := range algorithms {
			if other == alg {
				continue
			}
			// A key of another algorithm, with the token's own `alg` allowed.
			if !rejected(c.Token, alg, parseJWK(cases[other].JWK)) {
				fail("%s: token was accepted with a %s key", alg, other)
			}
		}

		privJWK := parseJWK(c.PrivateJWK)
		raw, err := jwk.Export[*compsig.PrivateKey](privJWK)
		check(err, "%s: import jwt-pq's private JWK", alg)
		pubRaw, err := raw.Public().MarshalBinary()
		check(err, "%s: marshal public key", alg)
		if b64(pubRaw) != c.JWK["pub"] {
			fail("%s: jwt-pq's private JWK did not import as the same key", alg)
		}
		draft, err := raw.MarshalDraftBinary()
		check(err, "%s: marshal private key", alg)
		if b64(draft) != c.PrivateJWK["priv"] {
			fail("%s: compsig re-exported a different priv", alg)
		}

		own, err := jws.Sign([]byte(`{"sub":"from-jwt-pq-key"}`), jws.WithKey(alg, privJWK))
		check(err, "%s: sign with jwt-pq's private JWK", alg)
		_, err = jws.Verify(own, jws.WithKey(alg, pub))
		check(err, "%s: verify own signature with jwt-pq's public JWK", alg)
		fmt.Printf("Go imported jwt-pq's %s private JWK and signed with it\n", alg)
	}
	fmt.Println("PASS: Go verified jwt-pq tokens, rejected tampered tokens and wrong keys, thumbprints agree, private JWKs import")
}
