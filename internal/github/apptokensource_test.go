package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppTokenSource_Token_RSA(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Convert to JWK as expected by the token source
	jwkKey, err := jwk.Import(privateKey)
	require.NoError(t, err)

	pubJWK, err := jwk.PublicKeyOf(jwkKey)
	require.NoError(t, err)

	appID := "12345"
	source := newAppTokenSource(jwkKey, appID)

	beforeToken := time.Now()
	token, err := source.Token()
	afterToken := time.Now()

	require.NoError(t, err)
	require.NotNil(t, token)

	// Verify token structure
	assert.NotEmpty(t, token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.True(t, token.Expiry.After(afterToken.Add(9*time.Minute)), "expiry should be ~10 minutes in future")
	assert.True(t, token.Expiry.Before(beforeToken.Add(11*time.Minute)), "expiry should be ~10 minutes in future")

	// Verify signature through jws.Verify (delegatingSigner -> builtinRS256 -> jwsbb -> dsig.Sign -> dsig.Verify)
	_, err = jws.Verify([]byte(token.AccessToken), jws.WithKey(jwa.RS256(), pubJWK), jws.WithAlgorithmMatch(true))
	require.NoError(t, err)

	// Verify signature rejection against a non-matching RSA public key
	_, err = jws.Verify([]byte(token.AccessToken), jws.WithKey(jwa.RS256(), &otherKey.PublicKey))
	require.Error(t, err)

	// Parse and cryptographically verify the JWT with the matching RSA public key
	parsed, err := jwt.Parse([]byte(token.AccessToken), jwt.WithKey(jwa.RS256(), &privateKey.PublicKey))
	require.NoError(t, err)

	issuer, ok := parsed.Issuer()
	assert.True(t, ok, "issuer should be present")
	assert.Equal(t, appID, issuer)

	iat, ok := parsed.IssuedAt()
	assert.True(t, ok, "iat should be present")

	_, ok = parsed.Expiration()
	assert.True(t, ok, "exp should be present")

	// Verify IssuedAt is backdated by ~60 seconds
	assert.True(t, iat.Before(beforeToken), "iat should be backdated")
	assert.True(t, iat.After(beforeToken.Add(-90*time.Second)), "iat should be backdated by ~60 seconds")
}

func TestAppTokenSource_Token_KMS(t *testing.T) {
	mockClient := &mockKMSClient{
		signFunc: func(ctx context.Context, in *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error) {
			// Return a valid RS256-length signature (256 bytes for 2048-bit key)
			signature := make([]byte, 256)
			for i := range signature {
				signature[i] = byte(i)
			}
			return &kms.SignOutput{Signature: signature}, nil
		},
	}

	key := kmsSigningKey{
		client: mockClient,
		arn:    "arn:aws:kms:us-east-1:123456789:key/test-key",
	}

	appID := "67890"
	source := newAppTokenSource(key, appID)

	token, err := source.Token()

	require.NoError(t, err)
	require.NotNil(t, token)
	assert.NotEmpty(t, token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
}

func TestAppTokenSource_Token_InvalidKey(t *testing.T) {
	// Use an invalid key type
	source := newAppTokenSource("invalid-key", "12345")

	_, err := source.Token()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "sign JWT")
}

func TestNewAppTokenSource_ReturnsCachedSource(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	jwkKey, err := jwk.Import(privateKey)
	require.NoError(t, err)

	source := NewAppTokenSource(jwkKey, "99999")

	// Verify it returns a TokenSource (interface type)
	assert.NotNil(t, source)

	// Should be able to get a token
	token, err := source.Token()
	require.NoError(t, err)
	assert.NotEmpty(t, token.AccessToken)
}

func TestAppTokenSource_Token_Concurrent(t *testing.T) {
	const (
		workers = 16
		appID   = "54321"
	)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	jwkKey, err := jwk.Import(rsaKey)
	require.NoError(t, err)

	kmsRSAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	kmsKey := kmsSigningKey{
		client: &mockKMSClient{
			signFunc: func(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
				sig, signErr := rsa.SignPKCS1v15(rand.Reader, kmsRSAKey, crypto.SHA256, in.Message)
				if signErr != nil {
					return nil, signErr
				}
				return &kms.SignOutput{Signature: sig}, nil
			},
		},
		arn: "arn:aws:kms:us-east-1:123456789:key/concurrent-test-key",
	}

	testCases := []struct {
		name   string
		source *appTokenSource
		pubKey *rsa.PublicKey
	}{
		{
			name:   "jwk.Key",
			source: newAppTokenSource(jwkKey, appID),
			pubKey: &rsaKey.PublicKey,
		},
		{
			name:   "kmsSigningKey",
			source: newAppTokenSource(kmsKey, appID),
			pubKey: &kmsRSAKey.PublicKey,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tokens := make([]string, workers)
			errs := make([]error, workers)

			var wg sync.WaitGroup
			for i := range workers {
				wg.Go(func() {
					tok, err := tc.source.Token()
					errs[i] = err
					if tok != nil {
						tokens[i] = tok.AccessToken
					}
				})
			}
			wg.Wait()

			for i := range workers {
				require.NoError(t, errs[i], "worker %d failed to mint token", i)
				require.NotEmpty(t, tokens[i], "worker %d returned empty token", i)

				parsed, err := jwt.Parse([]byte(tokens[i]), jwt.WithKey(jwa.RS256(), tc.pubKey))
				require.NoError(t, err, "worker %d token failed verification", i)

				issuer, ok := parsed.Issuer()
				assert.True(t, ok)
				assert.Equal(t, appID, issuer)
			}
		})
	}
}
