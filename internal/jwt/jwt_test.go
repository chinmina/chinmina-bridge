package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"crypto/ed25519"

	"github.com/justinas/alice"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v3"
	"github.com/chinmina/chinmina-bridge/internal/audit"
	"github.com/chinmina/chinmina-bridge/internal/config"
	"github.com/chinmina/chinmina-bridge/internal/jwt/jwxtest"
	"github.com/chinmina/chinmina-bridge/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

/*
Portions of this file copied from:
	https://github.com/auth0/go-jwt-middleware/blob/b4b1b5f6d1b1eb3c7f4538a29f2caf2889693619/examples/http-jwks-example/main_test.go

Usage licensed under the MIT License (MIT) (see text at end of file).

All modifications are released under the GPL 3.0 license as documented in the project root.
*/

func TestMiddleware(t *testing.T) {
	expectedOrganizationSlug := "test-organization"

	testCases := []struct {
		name           string
		buildToken     func() jwt.Token
		audienceCheck  string
		wantStatusCode int
		wantBodyText   string
		options        []jwtmiddleware.Option
	}{
		{
			name: "has subject",
			buildToken: func() jwt.Token {
				tok := makeToken([]string{"audience"}, "subject", "issuer")
				claims := custom(expectedOrganizationSlug, "test-pipeline")
				require.NoError(t, claims.SetOnToken(tok))
				return jwxtest.AddTimingClaims(tok)
			},
			audienceCheck:  "audience",
			wantStatusCode: http.StatusOK,
			wantBodyText:   "",
		},
		{
			name: "does not have subject",
			buildToken: func() jwt.Token {
				tok := makeToken([]string{"audience"}, "", "issuer")
				claims := custom(expectedOrganizationSlug, "test-pipeline")
				require.NoError(t, claims.SetOnToken(tok))
				return jwxtest.AddTimingClaims(tok)
			},
			audienceCheck:  "audience",
			wantStatusCode: http.StatusUnauthorized,
			wantBodyText:   "The access token is invalid",
		},
		{
			name: "does not have an audience",
			buildToken: func() jwt.Token {
				tok := makeToken([]string{}, "", "issuer")
				claims := custom(expectedOrganizationSlug, "test-pipeline")
				require.NoError(t, claims.SetOnToken(tok))
				return jwxtest.AddTimingClaims(tok)
			},
			audienceCheck:  "an-actor-demands-an",
			wantStatusCode: http.StatusUnauthorized,
			wantBodyText:   "The access token is invalid",
		},
		{
			name: "no validity period",
			buildToken: func() jwt.Token {
				tok := makeToken([]string{"audience"}, "subject", "issuer")
				claims := custom(expectedOrganizationSlug, "test-pipeline")
				require.NoError(t, claims.SetOnToken(tok))
				return tok
			},
			audienceCheck:  "audience",
			wantStatusCode: http.StatusUnauthorized,
			wantBodyText:   "The access token is invalid",
		},
		{
			name: "mismatched organization",
			buildToken: func() jwt.Token {
				tok := makeToken([]string{"audience"}, "subject", "issuer")
				claims := custom("that dog ain't gonna hunt", "test-pipeline")
				require.NoError(t, claims.SetOnToken(tok))
				return jwxtest.AddTimingClaims(tok)
			},
			audienceCheck:  "audience",
			wantStatusCode: http.StatusUnauthorized,
			wantBodyText:   "The access token is invalid",
		},
	}

	j := jwxtest.NewJWK(t)

	testServer := jwxtest.SetupJWKSServer(t, j)
	defer testServer.Close()

	successHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			testhelpers.SetupLogger(t)

			ctx, _ := audit.Context(context.Background())

			request, err := http.NewRequestWithContext(ctx, http.MethodGet, "", nil)
			require.NoError(t, err)

			cfg := config.AuthorizationConfig{
				Audience:                  test.audienceCheck,
				IssuerURL:                 testServer.URL,
				BuildkiteOrganizationSlug: expectedOrganizationSlug,
			}

			token := jwxtest.SignToken(t, j, testServer.URL, test.buildToken())
			request.Header.Set("Authorization", "Bearer "+token)

			responseRecorder := httptest.NewRecorder()

			authMiddleware, err := Middleware(cfg, test.options...)
			require.NoError(t, err)

			testMiddleware := alice.New(audit.Middleware(), authMiddleware)

			handler := testMiddleware.Then(successHandler)
			handler.ServeHTTP(responseRecorder, request)

			assert.Equal(t, test.wantStatusCode, responseRecorder.Code)
			assert.Contains(t, responseRecorder.Body.String(), test.wantBodyText)

			// once the request has been processed, the audit log should have the necessary details
			auditEntry := audit.Log(ctx)
			if test.wantStatusCode == http.StatusOK {
				assert.True(t, auditEntry.Authorized)
				assert.Empty(t, auditEntry.Error)
				assert.NotEmpty(t, auditEntry.AuthIssuer)
				assert.Equal(t, "subject", auditEntry.AuthSubject)
				assert.ElementsMatch(t, []string{"audience"}, auditEntry.AuthAudience)
				assert.NotZero(t, auditEntry.AuthExpirySecs)
				// Verify Buildkite identity fields are populated from claims
				assert.Equal(t, expectedOrganizationSlug, auditEntry.OrganizationSlug)
				assert.Equal(t, "test-pipeline", auditEntry.PipelineSlug)
				assert.Equal(t, "default-jobid", auditEntry.JobID)
				assert.Equal(t, 0, auditEntry.BuildNumber)
				assert.Equal(t, "default-buildbranch", auditEntry.BuildBranch)
			} else {
				assert.False(t, auditEntry.Authorized)
				assert.NotEmpty(t, auditEntry.Error)
				assert.Empty(t, auditEntry.AuthIssuer)
				assert.Empty(t, auditEntry.AuthSubject)
				assert.Empty(t, auditEntry.AuthAudience)
				assert.Zero(t, auditEntry.AuthExpirySecs)
				// Verify Buildkite identity fields remain zero-valued on auth failure
				assert.Empty(t, auditEntry.OrganizationSlug)
				assert.Empty(t, auditEntry.PipelineSlug)
				assert.Empty(t, auditEntry.JobID)
				assert.Zero(t, auditEntry.BuildNumber)
				assert.Empty(t, auditEntry.BuildBranch)
			}
		})
	}
}

func TestMiddleware_MissingAuthHeader(t *testing.T) {
	testhelpers.SetupLogger(t)

	j := jwxtest.NewJWK(t)

	testServer := jwxtest.SetupJWKSServer(t, j)
	defer testServer.Close()

	ctx, _ := audit.Context(context.Background())

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "", nil)
	require.NoError(t, err)

	cfg := config.AuthorizationConfig{
		Audience:                  "audience",
		IssuerURL:                 testServer.URL,
		BuildkiteOrganizationSlug: "test-organization",
	}

	responseRecorder := httptest.NewRecorder()

	authMiddleware, err := Middleware(cfg)
	require.NoError(t, err)

	testMiddleware := alice.New(audit.Middleware(), authMiddleware)

	successHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := testMiddleware.Then(successHandler)
	handler.ServeHTTP(responseRecorder, request)

	assert.Equal(t, http.StatusUnauthorized, responseRecorder.Code)
	assert.Equal(t, `Bearer realm="api"`, responseRecorder.Header().Get("WWW-Authenticate"))
	assert.JSONEq(t, `{"error":"invalid_token"}`, responseRecorder.Body.String())
}

func TestMiddleware_RejectsUntrustedAndMalformedTokens(t *testing.T) {
	const (
		expectedOrg      = "test-organization"
		expectedAudience = "audience"
	)

	j := jwxtest.NewJWK(t)

	var jkuFetched atomic.Bool
	attackerRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	attackerPubJWK, err := jwk.Import(&attackerRSA.PublicKey)
	require.NoError(t, err)
	require.NoError(t, attackerPubJWK.Set(jwk.KeyIDKey, "attacker-kid"))
	require.NoError(t, attackerPubJWK.Set(jwk.AlgorithmKey, jwa.RS256()))

	inlinePubJWK, err := jwk.Import(&attackerRSA.PublicKey)
	require.NoError(t, err)
	require.NoError(t, inlinePubJWK.Set(jwk.KeyIDKey, "test-kid"))
	require.NoError(t, inlinePubJWK.Set(jwk.AlgorithmKey, jwa.RS256()))

	attackerJWKSServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jkuFetched.Store(true)
		set := jwk.NewSet()
		_ = set.AddKey(attackerPubJWK)
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, set)
	}))
	defer attackerJWKSServer.Close()

	buildValidToken := func(issuer string) jwt.Token {
		tok := makeToken([]string{expectedAudience}, "subject", issuer)
		claims := custom(expectedOrg, "test-pipeline")
		require.NoError(t, claims.SetOnToken(tok))
		return jwxtest.AddTimingClaims(tok)
	}

	kidHeaders := func(kid string) jws.Headers {
		hdrs := jws.NewHeaders()
		require.NoError(t, hdrs.Set(jws.KeyIDKey, kid))
		return hdrs
	}

	trustedPubDER, err := x509.MarshalPKIXPublicKey(&j.PrivateKey().PublicKey)
	require.NoError(t, err)

	trustedPubJWK, err := jwk.PublicKeyOf(j.Key())
	require.NoError(t, err)
	trustedPubJWKBytes, err := json.Marshal(trustedPubJWK)
	require.NoError(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	algNoneWithKidHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT","kid":"test-kid"}`))
	smallOrderEdDSAHeader := base64.RawURLEncoding.EncodeToString([]byte(
		`{"alg":"EdDSA","typ":"JWT","kid":"test-kid","jwk":{"kty":"OKP","crv":"Ed25519","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}`,
	))
	zeroEdDSASig := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))

	signParts := func(t *testing.T, issuer string) []string {
		t.Helper()
		tok := jwxtest.SignToken(t, j, issuer, buildValidToken(issuer))
		parts := strings.Split(tok, ".")
		require.Len(t, parts, 3)
		return parts
	}

	testCases := []struct {
		name          string
		token         func(t *testing.T, issuer string) string
		wantJWKSFetch bool
	}{
		{
			name: "alg none via WithInsecureNoSignature",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithInsecureNoSignature())
				require.NoError(t, err)
				return string(signed)
			},
		},
		{
			name: "alg none with trusted kid and empty signature",
			token: func(t *testing.T, issuer string) string {
				parts := signParts(t, issuer)
				return algNoneWithKidHeader + "." + parts[1] + "."
			},
		},
		{
			name: "HS256 algorithm confusion with RSA public key DER bytes",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.HS256(), trustedPubDER, jws.WithProtectedHeaders(kidHeaders("test-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
		},
		{
			name: "HS256 algorithm confusion with RSA public JWK JSON bytes",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.HS256(), trustedPubJWKBytes, jws.WithProtectedHeaders(kidHeaders("test-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
		},
		{
			name: "HS256 with arbitrary secret bytes",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.HS256(), []byte("attacker-shared-secret"), jws.WithProtectedHeaders(kidHeaders("test-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
		},
		{
			name: "ES256 asymmetric algorithm rejected",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.ES256(), ecKey, jws.WithProtectedHeaders(kidHeaders("test-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
		},
		{
			name: "EdDSA asymmetric algorithm rejected",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.EdDSA(), edKey, jws.WithProtectedHeaders(kidHeaders("test-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
		},
		{
			name: "EdDSA with small-order Ed25519 inline jwk rejected",
			token: func(t *testing.T, issuer string) string {
				parts := signParts(t, issuer)
				return smallOrderEdDSAHeader + "." + parts[1] + "." + zeroEdDSASig
			},
		},
		{
			name: "bearer header containing LF rejected at extraction",
			token: func(t *testing.T, issuer string) string {
				parts := signParts(t, issuer)
				return parts[0][:4] + "\n" + parts[0][4:] + "." + parts[1] + "." + parts[2]
			},
		},
		{
			name: "bearer header containing CR rejected at extraction",
			token: func(t *testing.T, issuer string) string {
				parts := signParts(t, issuer)
				return parts[0] + "." + parts[1][:4] + "\r" + parts[1][4:] + "." + parts[2]
			},
		},
		{
			name: "bearer header containing CRLF rejected at extraction",
			token: func(t *testing.T, issuer string) string {
				parts := signParts(t, issuer)
				return parts[0] + "." + parts[1] + "." + parts[2][:4] + "\r\n" + parts[2][4:]
			},
		},
		{
			name: "untrusted kid signed with untrusted RSA key",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.RS256(), attackerRSA, jws.WithProtectedHeaders(kidHeaders("untrusted-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
			wantJWKSFetch: true,
		},
		{
			name: "untrusted kid signed with trusted RSA key",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.RS256(), j.PrivateKey(), jws.WithProtectedHeaders(kidHeaders("unknown-kid"))))
				require.NoError(t, err)
				return string(signed)
			},
			wantJWKSFetch: true,
		},
		{
			name: "missing kid signed with untrusted RSA key",
			token: func(t *testing.T, issuer string) string {
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.RS256(), attackerRSA))
				require.NoError(t, err)
				return string(signed)
			},
			wantJWKSFetch: true,
		},
		{
			name: "unknown jku header abuse",
			token: func(t *testing.T, issuer string) string {
				hdrs := kidHeaders("attacker-kid")
				require.NoError(t, hdrs.Set(jws.JWKSetURLKey, attackerJWKSServer.URL+"/jwks.json"))
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.RS256(), attackerRSA, jws.WithProtectedHeaders(hdrs)))
				require.NoError(t, err)
				return string(signed)
			},
			wantJWKSFetch: true,
		},
		{
			name: "inline jwk header abuse",
			token: func(t *testing.T, issuer string) string {
				hdrs := kidHeaders("test-kid")
				require.NoError(t, hdrs.Set(jws.JWKKey, inlinePubJWK))
				signed, err := jwt.Sign(buildValidToken(issuer), jwt.WithKey(jwa.RS256(), attackerRSA, jws.WithProtectedHeaders(hdrs)))
				require.NoError(t, err)
				return string(signed)
			},
			wantJWKSFetch: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			testhelpers.SetupLogger(t)

			var jwksRequests atomic.Int32
			testServer := jwxtest.SetupJWKSServer(t, j)
			defer testServer.Close()

			baseHandler := testServer.Config.Handler
			testServer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				jwksRequests.Add(1)
				baseHandler.ServeHTTP(w, r)
			})

			cfg := config.AuthorizationConfig{
				Audience:                  expectedAudience,
				IssuerURL:                 testServer.URL,
				BuildkiteOrganizationSlug: expectedOrg,
			}

			authMiddleware, err := Middleware(cfg)
			require.NoError(t, err)

			ctx, _ := audit.Context(context.Background())
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, "", nil)
			require.NoError(t, err)

			request.Header.Set("Authorization", "Bearer "+tc.token(t, testServer.URL))

			responseRecorder := httptest.NewRecorder()
			nextCalled := false
			nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			})

			handler := alice.New(audit.Middleware(), authMiddleware).Then(nextHandler)
			handler.ServeHTTP(responseRecorder, request)

			assert.False(t, nextCalled, "next handler must not be called on rejected token")
			assert.Equal(t, http.StatusUnauthorized, responseRecorder.Code)
			assert.Equal(t, `Bearer realm="api", error="invalid_token", error_description="The access token is invalid"`, responseRecorder.Header().Get("WWW-Authenticate"))
			assert.JSONEq(t, `{"error":"invalid_token","error_description":"The access token is invalid"}`, responseRecorder.Body.String())

			if tc.wantJWKSFetch {
				assert.Positive(t, jwksRequests.Load(), "RS256 verification should consult trusted JWKS")
			} else {
				assert.Zero(t, jwksRequests.Load(), "token must be rejected before key resolution")
			}

			auditEntry := audit.Log(ctx)
			assert.NotEmpty(t, auditEntry.Error)
			assert.Equal(t, &audit.Entry{
				Method: http.MethodGet,
				Status: http.StatusUnauthorized,
				Error:  auditEntry.Error,
			}, auditEntry)
		})
	}

	assert.False(t, jkuFetched.Load(), "middleware must not fetch keys from untrusted jku URLs")
}

func TestMiddleware_RejectsMissingKidWithMultipleJWKSKeys(t *testing.T) {
	testhelpers.SetupLogger(t)

	const (
		expectedOrg      = "test-organization"
		expectedAudience = "audience"
		issuerURL        = "https://issuer.example.test"
	)

	key1 := jwxtest.NewJWK(t)
	require.NoError(t, key1.Key().Set(jwk.KeyIDKey, "kid-1"))
	pub1, err := jwk.PublicKeyOf(key1.Key())
	require.NoError(t, err)

	key2 := jwxtest.NewJWK(t)
	require.NoError(t, key2.Key().Set(jwk.KeyIDKey, "kid-2"))
	pub2, err := jwk.PublicKeyOf(key2.Key())
	require.NoError(t, err)

	tok := makeToken([]string{expectedAudience}, "subject", issuerURL)
	claims := custom(expectedOrg, "test-pipeline")
	require.NoError(t, claims.SetOnToken(tok))
	tok = jwxtest.AddTimingClaims(tok)

	// Sign with a trusted key's raw *rsa.PrivateKey so no kid header is emitted.
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key1.PrivateKey()))
	require.NoError(t, err)

	sendToken := func(t *testing.T, staticKeys ...jwk.Key) (int, string, *audit.Entry) {
		t.Helper()

		set := jwk.NewSet()
		for _, k := range staticKeys {
			require.NoError(t, set.AddKey(k))
		}
		staticJWKSBytes, err := json.Marshal(set)
		require.NoError(t, err)

		authMiddleware, err := Middleware(config.AuthorizationConfig{
			Audience:                  expectedAudience,
			IssuerURL:                 issuerURL,
			BuildkiteOrganizationSlug: expectedOrg,
			ConfigurationStatic:       string(staticJWKSBytes),
		})
		require.NoError(t, err)

		ctx, _ := audit.Context(context.Background())
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "", nil)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+string(signed))

		responseRecorder := httptest.NewRecorder()
		handler := alice.New(audit.Middleware(), authMiddleware).Then(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		handler.ServeHTTP(responseRecorder, request)

		return responseRecorder.Code, responseRecorder.Body.String(), audit.Log(ctx)
	}

	// Single-key JWKS accepts the missing-kid token via default key fallback,
	// isolating multiple-key ambiguity as the reason for rejection below.
	status, _, singleKeyAudit := sendToken(t, pub1)
	assert.Equal(t, http.StatusOK, status)
	assert.True(t, singleKeyAudit.Authorized)

	status, body, multiKeyAudit := sendToken(t, pub1, pub2)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.JSONEq(t, `{"error":"invalid_token","error_description":"The access token is invalid"}`, body)
	assert.NotEmpty(t, multiKeyAudit.Error)
	assert.Equal(t, &audit.Entry{
		Method: http.MethodGet,
		Status: http.StatusUnauthorized,
		Error:  multiKeyAudit.Error,
	}, multiKeyAudit)
}

func TestAuditClaimsMiddleware_SpanAttributes(t *testing.T) {
	testhelpers.SetupLogger(t)

	// Set up span recorder to capture span attributes
	spanRecorder := tracetest.NewSpanRecorder()
	tracerProvider := trace.NewTracerProvider(trace.WithSpanProcessor(spanRecorder))
	otel.SetTracerProvider(tracerProvider)
	tracer := tracerProvider.Tracer("test")

	// Create test claims
	claims := &BuildkiteClaims{
		OrganizationSlug: "test-org",
		PipelineSlug:     "test-pipeline",
		JobID:            "test-job-123",
		BuildNumber:      42,
		BuildBranch:      "test-branch",
	}

	// Set up context with claims and span
	ctx, span := tracer.Start(context.Background(), "test-span")
	ctx = ContextWithBuildkiteClaims(ctx, claims)
	ctx, _ = audit.Context(ctx)

	// Create test request and response
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	w := httptest.NewRecorder()

	// Call middleware
	handler := auditClaimsMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(w, req)

	// End span explicitly to ensure it's recorded
	span.End()

	// Get recorded spans
	spans := spanRecorder.Ended()
	require.Len(t, spans, 1, "expected exactly one span to be recorded")
	recordedSpan := spans[0]

	// Verify span attributes
	attrs := recordedSpan.Attributes()
	expectedAttrs := []attribute.KeyValue{
		attribute.String("buildkite.organization_slug", "test-org"),
		attribute.String("buildkite.pipeline_slug", "test-pipeline"),
		attribute.String("buildkite.job_id", "test-job-123"),
		attribute.Int("buildkite.build_number", 42),
		attribute.String("buildkite.build_branch", "test-branch"),
	}

	for _, expectedAttr := range expectedAttrs {
		assert.Contains(t, attrs, expectedAttr, "span should contain attribute %s", expectedAttr.Key)
	}
}

// custom creates BuildkiteClaims with default test values for org and pipeline.
func custom(org, pipeline string) BuildkiteClaims {
	return BuildkiteClaims{
		OrganizationSlug: org,
		PipelineSlug:     pipeline,
		PipelineID:       pipeline + "--UUID",
		BuildNumber:      0,
		BuildBranch:      "default-buildbranch",
		BuildCommit:      "default-buildcommit",
		JobID:            "default-jobid",
		AgentID:          "default-agentid",
	}
}

// makeToken creates a new JWT token with standard claims.
func makeToken(audience []string, subject, issuer string) jwt.Token {
	tok := jwt.New()
	if len(audience) > 0 {
		_ = tok.Set(jwt.AudienceKey, audience)
	}
	if subject != "" {
		_ = tok.Set(jwt.SubjectKey, subject)
	}
	if issuer != "" {
		_ = tok.Set(jwt.IssuerKey, issuer)
	}
	return tok
}

/*
Portions of this file copied from https://github.com/auth0/go-jwt-middleware/blob/b4b1b5f6d1b1eb3c7f4538a29f2caf2889693619/examples/http-jwks-example/main.go

Those portions are licensed under the MIT License (MIT) as follows:

The MIT License (MIT)

Copyright (c) 2015 Auth0, Inc. <support@auth0.com> (http://auth0.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
