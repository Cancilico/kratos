// Copyright © 2026 Cancilico GmbH
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/x"
	"github.com/ory/x/sqlxx"
)

type cvisionRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cvisionRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func cvisionTestIdentity() *identity.Identity {
	id := uuid.Must(uuid.NewV4())
	return &identity.Identity{
		ID:            id,
		SchemaID:      "default",
		Traits:        identity.Traits(`{"email":"invitee@example.test"}`),
		MetadataAdmin: sqlxx.NullJSONRawMessage(`{"unrelated":"preserved","cvision_google_link_grant":{"version":1,"kind":"workspace","invitation_id":"a9cd115b-eab0-4282-97f6-5d8d7b10de88"}}`),
		VerifiableAddresses: []identity.VerifiableAddress{{
			Value:      "invitee@example.test",
			Via:        identity.AddressTypeEmail,
			Status:     identity.VerifiableAddressStatusPending,
			IdentityID: id,
		}},
	}
}

func TestCVisionPolicyConfigFromEnvironment(t *testing.T) {
	t.Setenv(cvisionPolicyEnabledEnv, "false")
	config, err := cvisionPolicyConfigFromEnvironment()
	require.NoError(t, err)
	assert.Nil(t, config)

	t.Setenv(cvisionPolicyEnabledEnv, "true")
	t.Setenv(cvisionPolicyURLEnv, "http://backend.test/policy")
	t.Setenv(cvisionPolicyTokenEnv, "token")
	_, err = cvisionPolicyConfigFromEnvironment()
	require.ErrorContains(t, err, "HTTPS")

	t.Setenv(cvisionPolicyURLEnv, "https://backend.test/policy")
	t.Setenv(cvisionPolicyTokenEnv, "")
	_, err = cvisionPolicyConfigFromEnvironment()
	require.ErrorContains(t, err, cvisionPolicyTokenEnv)
}

func TestCVisionConflictDecisionMergesExactInvitation(t *testing.T) {
	existing := cvisionTestIdentity()
	client := &http.Client{Transport: cvisionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		assert.Equal(t, "policy-token", req.Header.Get("X-Kratos-Link-Policy-Token"))
		body, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		assert.Equal(t, existing.ID.String(), gjson.GetBytes(body, "identity_id").String())
		assert.Equal(t, "google", gjson.GetBytes(body, "provider").String())
		assert.Equal(t, "invitee@example.test", gjson.GetBytes(body, "email").String())
		assert.Equal(t, float64(1), gjson.GetBytes(body, "grant.version").Float())
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"action":"merge","target_identity_id":"` + existing.ID.String() + `"}`)),
			Header:     make(http.Header),
		}, nil
	})}

	verdict, err := cvisionConflictDecision(
		context.Background(),
		client,
		&cvisionPolicyConfig{url: "https://backend.test/policy", token: "policy-token"},
		existing,
		"google",
		&Claims{Email: " INVITEE@EXAMPLE.TEST ", EmailVerified: x.ConvertibleBoolean(true)},
	)

	require.NoError(t, err)
	assert.Equal(t, ConflictingIdentityVerdictMerge, verdict)
	assert.Equal(t, "preserved", gjson.GetBytes(existing.MetadataAdmin, "unrelated").String())
	assert.False(t, gjson.GetBytes(existing.MetadataAdmin, cvisionGrantMetadataKey).Exists())
	require.Len(t, existing.VerifiableAddresses, 1)
	assert.True(t, existing.VerifiableAddresses[0].Verified)
	assert.Equal(t, identity.VerifiableAddressStatusCompleted, existing.VerifiableAddresses[0].Status)
	assert.NotNil(t, existing.VerifiableAddresses[0].VerifiedAt)
}

func TestCVisionConflictDecisionFailsClosed(t *testing.T) {
	testCases := []struct {
		name     string
		provider string
		claims   *Claims
		mutate   func(*identity.Identity)
	}{
		{name: "non-google", provider: "github", claims: &Claims{Email: "invitee@example.test", EmailVerified: true}},
		{name: "unverified", provider: "google", claims: &Claims{Email: "invitee@example.test", EmailVerified: false}},
		{name: "different email", provider: "google", claims: &Claims{Email: "other@example.test", EmailVerified: true}},
		{name: "service schema", provider: "google", claims: &Claims{Email: "invitee@example.test", EmailVerified: true}, mutate: func(i *identity.Identity) { i.SchemaID = "service" }},
		{name: "missing grant", provider: "google", claims: &Claims{Email: "invitee@example.test", EmailVerified: true}, mutate: func(i *identity.Identity) { i.MetadataAdmin = sqlxx.NullJSONRawMessage(`{"unrelated":"preserved"}`) }},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			existing := cvisionTestIdentity()
			if testCase.mutate != nil {
				testCase.mutate(existing)
			}
			called := false
			client := &http.Client{Transport: cvisionRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
				called = true
				return nil, assert.AnError
			})}
			verdict, err := cvisionConflictDecision(context.Background(), client, &cvisionPolicyConfig{url: "https://backend.test/policy", token: "token"}, existing, testCase.provider, testCase.claims)
			require.NoError(t, err)
			assert.Equal(t, ConflictingIdentityVerdictReject, verdict)
			assert.False(t, called)
		})
	}
}

func TestCVisionConflictDecisionRejectsWrongBackendTargetWithoutMutation(t *testing.T) {
	existing := cvisionTestIdentity()
	client := &http.Client{Transport: cvisionRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"action":"merge","target_identity_id":"` + uuid.Must(uuid.NewV4()).String() + `"}`)),
			Header:     make(http.Header),
		}, nil
	})}

	verdict, err := cvisionConflictDecision(context.Background(), client, &cvisionPolicyConfig{url: "https://backend.test/policy", token: "token"}, existing, "google", &Claims{Email: "invitee@example.test", EmailVerified: true})

	require.NoError(t, err)
	assert.Equal(t, ConflictingIdentityVerdictReject, verdict)
	assert.True(t, gjson.GetBytes(existing.MetadataAdmin, cvisionGrantMetadataKey).Exists())
	assert.False(t, existing.VerifiableAddresses[0].Verified)
}
